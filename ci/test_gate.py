import tempfile
from pathlib import Path
import copy
import hashlib
import subprocess
import os
import unittest
import gate
from capture import scan


class Evidence(unittest.TestCase):
    def setUp(self):
        self.identity = {"sha":"a"*40, "run":"42", "attempt":"1", "repository":"org/name"}
        self.payload = {"identity":self.identity, "job":"preview", "cases":["one", "two"]}
        self.raw = gate.encode(self.payload)
        self.anchor = hashlib.sha256(self.raw).hexdigest()

    def verify(self, raw=None, anchor=None, identity=None):
        return gate.verify(raw or self.raw, anchor or self.anchor, identity or self.identity, "preview")

    def test_metadata_requires_reference_projection(self):
        self.assertIn("metadata", gate.REQUIRE["metadata"].split())
        self.assertEqual(gate.REFERENCE["metadata"], "24 normalized metadata projections against build_metadata")

    def test_fuzz_requires_growth_and_both_campaigns(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp)/"fuzz.log"
            stats = "edges=11 seeds=3 initial=10\n"
            campaigns = "".join(f"PASS {case}\n" for case in gate.FUZZ.values())
            log.write_text(stats + campaigns)
            self.assertEqual(gate.fuzz_cases(log), list(gate.FUZZ))
            for bad in (campaigns, stats*2 + campaigns, stats + campaigns.splitlines()[0],
                        stats.replace("11", "10") + campaigns, stats + campaigns*2):
                log.write_text(bad)
                with self.assertRaises(ValueError):
                    gate.fuzz_cases(log)

    def test_canary_encodings(self):
        for value in (b"secret", b"c2VjcmV0", b"736563726574", rb"\u0073\u0065\u0063\u0072\u0065\u0074"):
            with self.assertRaises(ValueError):
                scan(b"error: "+value, [b"secret"])
        scan(b"masked", [b"secret"])

    def test_exact_run(self):
        self.assertEqual(self.payload, self.verify())
        for key in self.identity:
            with self.assertRaises(ValueError):
                self.verify(identity={**self.identity,key:"different"})

    def test_tampering(self):
        for key in ("job","cases","identity"):
            payload = copy.deepcopy(self.payload)
            del payload[key]
            with self.assertRaises(ValueError):
                self.verify(raw=gate.encode(payload))
        with self.assertRaises(ValueError):
            self.verify(anchor="0"*64)
        with self.assertRaises(ValueError):
            gate.verify(self.raw,self.anchor,self.identity,"performance")

    def test_real_producer_and_swaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root/"platform.log"
            log.write_text("PASS JVM Kotlin and direct UniFFI, disabled bridge and missing library\nPASS Android Kotlin and direct UniFFI on x86_64 with default-off and fallback\nPASS offline universal APK on x86_64 emulator, cold and reopened\nPASS Android Keystore restart, account switch, recovery, expiry and remote revocation\nPASS Chromium offline restart and CORS\nPASS Android projection and invalid input\nPASS WebView offline cache and CORS\nPASS Android replay, changes and integrity against Linux\n")
            raw = gate.encode(gate.evidence(root,"platform", self.identity))
            (root/"report.json").write_bytes(raw)
            needs = {"platform":{"result":"success", "outputs":{"digest":gate.digest(raw)}}}
            def read():
                return gate.consume(root, "platform", self.identity, needs)
            self.assertEqual(read(), ["android","android_vault","chromium","device_ffi","jvm_ffi","offline_apk","replay_device","webview"])
            needs["platform"]["result"] = "failure"
            with self.assertRaises(ValueError):
                read()
            needs["platform"]["result"] = "success"
            for value in ("PASS Chromium offline restart and CORS\n", "PASS unrelated\n", log.read_text()+"extra"):
                log.write_text(value)
                with self.assertRaises(ValueError):
                    read()
            log.unlink()
            with self.assertRaises(ValueError):
                read()

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            gate.decode(b'{"sha":1,"sha":2}')

    def test_security_scans(self):
        import security
        run = dict(tool=dict(driver=dict(name="CodeQL",rules=[dict(id="r",properties={"security-severity":"7.0"})])),
                   results=[dict(ruleId="r")],invocations=[dict(executionSuccessful=True)])
        document = dict(version="2.1.0",runs=[run])
        path = "tests/webview/SessionProbe.java"
        loc = dict(physicalLocation=dict(artifactLocation=dict(uri=path),region=dict(startLine=34)))
        run["results"][0].update(locations=[loc], message=dict(text="private-canary"))
        run["tool"]["driver"]["rules"][0]["properties"]["security-severity"]="5.9"
        commit = security.head()
        run["versionControlProvenance"]=[dict(revisionId=commit)]
        good = dict(code=dict(java=dict(sha256="e"*64,**security.sarif(document))))
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            raw=security.render(good["code"],commit)
            self.assertNotIn(b"private-canary",raw)
            self.assertIn(path.encode(),raw)
            (root/"review.sarif").write_bytes(raw)
            security.check_projection(root,good,commit)
            source=root/"original"
            source.mkdir()
            (source/"java.sarif").write_bytes(gate.encode(document))
            good["code"]["java"]["sha256"]=gate.digest(gate.encode(document))
            raw=security.render(good["code"],commit)
            (root/"review.sarif").write_bytes(raw)
            output=root/"jvm.json"
            output.write_bytes(gate.encode(good))
            def reconcile():
                return subprocess.run(["node","ci/reconcile.cjs",source,output],capture_output=True,
                                      env={**os.environ,"EXPECTED_SHA":commit}).returncode
            self.assertEqual(reconcile(),0)
            proof=gate.decode((root/"reconciliation.json").read_bytes())
            self.assertEqual(proof,security.reconciliation(good["code"],commit))
            self.assertNotIn(b"private-canary",gate.encode(proof))
            # Remove the finding and re-seal the Python summaries. Node must detect
            # the discrepancy against the raw scanner result independently.
            reduced=copy.deepcopy(good)
            reduced["code"]["java"].update(findings=0,alerts=[])
            output.write_bytes(gate.encode(reduced))
            (root/"review.sarif").write_bytes(security.render(reduced["code"],commit))
            self.assertNotEqual(reconcile(),0)
            output.write_bytes(gate.encode(good))
            for before, after in ((b'"startLine":34',b'"startLine":33'), (commit.encode(),b'f'*40),
                                  (path.encode(), b'other.java'), (b'"ruleId":"r"',b'"ruleId":"x"')):
                (root/"review.sarif").write_bytes(raw.replace(before,after))
                with self.assertRaises(ValueError):
                    security.check_projection(root,good,commit)
        run["versionControlProvenance"]=[dict(revisionId="b"*40)]
        with self.assertRaises(ValueError):
            security.sarif(document)
        del run["versionControlProvenance"]
        for score in ["7.0","9.8","NaN","-1"]:
            run["tool"]["driver"]["rules"][0]["properties"]["security-severity"]=score
            with self.assertRaises(ValueError):
                security.sarif(document)
        run["results"]=[]
        self.assertEqual(security.sarif(document),dict(rules=1,findings=0,alerts=[],revisionSource="checkout"))
        run["tool"]["extensions"]=[{"rules":run["tool"]["driver"].pop("rules")}]
        self.assertEqual(security.sarif(document),dict(rules=1,findings=0,alerts=[],revisionSource="checkout"))
        run["invocations"][0]["executionSuccessful"]=False
        with self.assertRaises(ValueError):
            security.sarif(document)
        data = dict(code={k:dict(rules=1, findings=0,alerts=[], sha256="e"*64) for k in security.LANGUAGES},
                    dependency={k:dict(errors=0,warnings=0) for k in security.SCANS},
                    lock=security.sha(Path("Cargo.lock")), crates=security.inventory(),
                    secrets=dict(count=0,sha256="b"*64),deny="d"*64)
        self.assertEqual(security.audit(data),["security_reports"])
        for section in ("code","dependency"):
            for name in data[section]:
                bad=copy.deepcopy(data)
                del bad[section][name]
                with self.assertRaises(ValueError):
                    security.audit(bad)
        for key in ("errors","warnings"):
            bad=copy.deepcopy(data)
            bad["dependency"]["advisories"][key]=1
            with self.assertRaises(ValueError):
                security.audit(bad)
        data["secrets"]["count"]=1
        with self.assertRaises(ValueError):
            security.audit(data)

    def test_independent_review(self):
        import review
        data = dict(repository=review.REPO, revision="a"*40, lock="a"*64, crate="b"*64)
        accepted = dict(user=dict(id=31, type="User"), commit_id=data["revision"],
                        state="APPROVED", author_association="MEMBER", body=review.message(data))
        self.assertTrue(review.approved([accepted], data, 31, 32))
        for change in (dict(state="DISMISSED"), dict(commit_id="b"*40), dict(body="LGTM"),
                       dict(author_association="NONE"), dict(user=dict(id=31,type="Bot"))):
            self.assertFalse(review.approved([accepted,{**accepted,**change}],data,31,32))
        for field in ("revision","crate","lock","repository"):
            self.assertFalse(review.approved([accepted],{**data,field:"c"*40},31,32))
        self.assertFalse(review.approved([accepted],data,31,31))
        self.assertFalse(review.approved([accepted],data,32,31))
        self.assertFalse(review.approved([],data,31,32))
        self.assertFalse(review.approved([{**accepted,"user":dict(id=review.AUTHOR_ID,type="User")}],
                                         data,review.AUTHOR_ID,32))

    def test_incomplete_or_duplicate(self):
        with self.assertRaises(ValueError):
            gate.coverage(["one","one"],{"one","two"})
        self.assertFalse(gate.coverage(["one"],{"one","two"}))
        self.assertFalse(gate.coverage([],set()))
        self.assertTrue(gate.coverage(["one","two"],{"one","two"}))


if __name__=="__main__":
    unittest.main()
