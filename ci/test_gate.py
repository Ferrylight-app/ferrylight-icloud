import json
import tempfile
from pathlib import Path
import copy
import hashlib
import subprocess
import os
import unittest
import gate
from test_probe_adb import ProbeAdb
from capture import scan, failure_site, reference_site


def timed_sample(row):
    import diagnostics
    from observations import observation
    key=row["case"]
    watch=key=="retry.success"
    proof=dict(windows=[[1700000000,1700000001],[1700000010,1700000013]])
    if watch:
        proof.update(ticks=[1,1,1],delays=[1000000000]*2,probes=[])
        for period,t in ((1,1700000000),(3,1735689599)):
            proof["probes"].append([dict(starts=[0,period,2*period],elapsed=2*period,waits=waits,
                streams=observation((130,diagnostics.failed(key,t,t),"",[]))) for waits in ([1]*(2*period),[period]*2)])
    for side,(t,_) in zip(("reference","candidate"),proof["windows"]):
        effects={"notified":key.endswith(".success")} if key.startswith("expiry") else dict(attempts=3 if watch else 1,files=[])
        row[side]=observation((130 if watch else 1,diagnostics.failed(key,t,t),"",effects))
    return proof


class DirectDeliveryModel(unittest.TestCase):
    """Model only. Never emit installed-client evidence or infer a commit from stdout."""

    @staticmethod
    def run_case(start, fault):
        # The intent reached storage. Failure of its readback prevents sending.
        durable = dict(cursor=start, pending=[["a","m"]], unverified=False)
        calls, writes = [], []
        tags = {"a":"old", "b":"old"}

        def modify(asset, proof, apply):
            calls.append(asset)
            if apply and tags[asset] == proof:
                tags[asset] = "changed"
                writes.append(asset)

        stage = "save"
        if fault != "intent-load":
            modify("a","old",fault != "lost-before")
            stage = "records/modify" if fault in ("lost-before","lost-after") else "delta"
        confirmed = stage == "delta"
        reply = dict(ok=confirmed, stage=stage, authenticated=True, codeAccepted=False)
        if confirmed:
            durable["unverified"] = True
            reply["changes"] = {"a":{"trash":True}}
        received = fault != "reject"
        if confirmed and received and fault not in ("store","load-old"):
            durable = dict(cursor="end", pending=[], unverified=False)
        code = 0 if confirmed and received and fault == "success" else 1
        reopened = json.loads(json.dumps(durable))

        def allowed(asset, master):
            return all(asset != a and master != m for a,m in reopened["pending"])

        # Retry uses the old proof and fresh tag, never the simulator's write log.
        if allowed("a","m") and tags["a"] == "old":
            modify("a","old",True)
        if allowed("b","n"):
            modify("b","old",True)
        return (code, reply, received, reopened,
                [allowed("alias","m"), allowed("a","third")], calls, writes)

    def test_delivery_and_restart(self):
        import delivery
        for start in ("previous","baseline"):
            # fault, status, stage, receipt accepted, cursor committed, requests, applications
            for fault,code,stage,accepted,committed,sent,applied in (
                    ("intent-load",1,"save",True,False,0,0),
                    ("lost-before",1,"records/modify",True,False,1,0),
                    ("lost-after",1,"records/modify",True,False,1,1),
                    ("reject",1,"delta",False,False,1,1),
                    ("store",1,"delta",True,False,1,1),
                    ("load-old",1,"delta",True,False,1,1),
                    ("load-new",1,"delta",True,True,1,1),
                    ("success",0,"delta",True,True,1,1)):
                with self.subTest(start=start,fault=fault):
                    status,reply,received,state,available,calls,writes = self.run_case(start,fault)
                    confirmed = stage == "delta"
                    delivery.check_direct_result(status,reply["ok"],code,confirmed)
                    self.assertEqual(reply["stage"],stage)
                    self.assertIs(reply["authenticated"],True)
                    self.assertIs(reply["codeAccepted"],False)
                    self.assertEqual(reply.get("changes"),{"a":{"trash":True}} if confirmed else None)
                    self.assertIs(received,accepted)
                    self.assertEqual(state,dict(cursor="end" if committed else start,
                        pending=[] if committed else [["a","m"]], unverified=confirmed and not committed))
                    self.assertEqual(available,[committed,committed])
                    self.assertEqual(calls,["a"]*sent+["b"])
                    self.assertEqual(writes,["a"]*applied+["b"])

    def test_independent_status_and_reply(self):
        import delivery
        for status,ok in ((0,True),(1,False),(1,True),(1,None),(130,False)):
            delivery.check_direct_result(status,ok,status,ok)
            for rc,value in ((status+1,ok),(status,not ok),(status,int(bool(ok))),(False,ok)):
                with self.assertRaises(ValueError):
                    delivery.check_direct_result(rc,value,status,ok)


class Evidence(unittest.TestCase):
    def test_public_observation_schema(self):
        from unittest.mock import patch
        from option_matrix import args
        from option_fresh import treatment
        import stream_capture as sc

        h = "a"*64
        common = dict(id="1"*32, source=h, status=0)
        pipes = dict(common, out=h, err=h, server=[])
        edge = dict(pipes, argv="-u alice --directory out --folder-structure none --xmp-sidecar".split(),
                    signal=0, before={}, files={}, elapsed=1, intervals=[], sent=0)
        option = dict(pipes, argv=args("smtp-password",1), watch=None, parts=[], files=[], profile=False, peak=0,
                      mail=[], body=h, browser=[], port=None)
        reopen = dict(id="2"*32, status=0, ui=[], out=h, err=h, body=h, server=[],
                      argv="--auth-only --no-progress-bar --username owner --cookie-directory private --password-provider keyring".split())
        fresh = dict(pipes, argv=treatment("password",2), body=h, binding=h, provider=[], ui=[], mail=[], guards=[],
                     port=None, reopen=reopen, stdin={k:v for k,v in reopen.items() if k!="argv"})
        public = dict(common, argv="-u alice -d out --folder-structure none".split(), trace=[], step="off", reason="retry",
                      size=1, position=0, body=h, signal=0, stdout=h, stderr=h, requests=[], writes=[], before={}, files={})
        smtp = dict(pipes, argv=("-u owner --auth-only --smtp-host 127.0.0.1 --smtp-port smtp --notification-email "
                                 "target@example.invalid --notification-email-from source@example.invalid").split(),
                    step="retry", signal=0, wire=[["DATA",True,False,451,h,h]])
        for group,name,side,row,bad in [
            ("edge","empty",0,edge,dict(files={"private":h})),
            ("option","smtp-password",1,option,dict(argv=option["argv"][:-1]+["private"])),
            ("fresh","password",2,fresh,dict(reopen=dict(reopen,extra="private"))),
            ("fresh","password",2,fresh,dict(stdin=dict(fresh["stdin"],status=False))),
            ("public409","retry","off",public,dict(trace=["private"])),
            ("smtp","DATA","retry",smtp,dict(wire=[["DATA",1,False,451,h,h]])),
        ]:
            with self.subTest(group=group), patch.object(sc,"write") as sink:
                expected = hashlib.sha256(json.dumps(row,sort_keys=True,separators=(",",":")).encode()).hexdigest()
                sc.observation(group,name,side,row)
                sink.assert_called_once_with("observation",[group,name,side,row["id"]],0,expected,h)
                sink.reset_mock()
                with patch.object(sc.json,"dumps") as encode:
                    for invalid in (dict(row,**bad),dict(row,extra="private"),dict(row,status=False),
                                    {k:v for k,v in row.items() if k!="source"}):
                        with self.assertRaises(ValueError):
                            sc.observation(group,name,side,invalid)
                    encode.assert_not_called()
                sink.assert_not_called()

    def test_before_adp_normalization(self):
        from adp_observer import observe
        from option_reference import auth_log
        clock = b"2025-01-02 12:34:56 "
        root = Path("/synthetic")
        lines = [b"line"] * 8
        lines[2] = b"DEBUG    Using session file /synthetic/.pyicloud/alice.session"
        raw = b"".join(clock + line + b"\n" for line in lines)
        events = ["validate/com"]
        def read(data):
            return observe(data, root, "a"*32, 0, events)
        sample = read(raw)
        self.assertEqual(sample["raw"], gate.digest(raw))
        self.assertEqual(sample["out"], auth_log(raw, root))
        self.assertNotIn(str(root), str(sample))
        changed = read(raw.replace(b"12:34", b"12:35"))
        self.assertNotEqual(sample["raw"], changed["raw"])
        self.assertEqual(sample["out"], changed["out"])
        self.assertNotEqual(sample["out"], read(raw.replace(b"line", b"edit"))["out"])
        for bad in (raw[:-1], raw.replace(b"\n", b"\r\n"), raw.replace(b"12:34", b"26:34"),
                    raw.replace(b"synthetic", b"other"), raw.replace(b"line", b"<root>")):
            with self.assertRaises((ValueError, AssertionError)):
                read(bad)
        events.append("requestPCS")
        with self.assertRaises(AssertionError):
            read(raw)

    def test_private_mobile_observations(self):
        import mobile_compare as m
        name="summary"
        def observe(out,code=0):
            return m.reference(name,code,out,b"",[],b"",{},"a"*64,m.INPUTS[name],m.CASES[name])
        out=b"3 in 6 pages, 35 ms; duplicate ids=2 no fingerprint=3 2 album members, 1 indexed 0 changed, 0 deleted"
        row,timer=observe(out)
        self.assertEqual(timer,35)
        self.assertEqual(row,observe(out.replace(b"35",b"946"))[0])
        self.assertNotEqual(row,observe(out+b" extra")[0])
        for bad in (out.replace(b"35",b"-1"),out.replace(b"=3",b"=2"),out*2):
            with self.assertRaises(ValueError):
                observe(bad)
        with self.assertRaises(ValueError):
            observe(out,False)
        self.assertNotEqual(m.commitment({name:row}),m.ROOT)

    def test_late_video_observations(self):
        import mobile_compare as m
        from mobile_dataset import media
        state=dict(located=True,removed=True,commits=1,transfers=[m.sha(media("late-video")[1])])
        out=b"capture date kept no location gained location 10 s deletions arrived"
        wire=b"putAsset 200 "
        m.video(out,wire,state)
        for timing in (b"9",b"11",b"missing"):
            with self.assertRaisesRegex(ValueError,"displayed-seconds"):
                m.video(out.replace(b"10",timing),wire,state)
        for message,stream,response,changed in (
                ("later-present",out,wire,dict(located=False)),("initially-absent",out[32:],wire,{}),
                ("one-registration",out,wire*2,{}),("one-registration",out,wire,dict(commits=True)),
                ("one-transfer",out,wire,dict(transfers=[])),("cleanup",out,wire,dict(removed=False)),
                ("capture-date",out[10:],wire,{})):
            with self.assertRaisesRegex(ValueError,message):
                m.video(stream,response,dict(state,**changed))

    def test_mobile_help_matches_both_reviewed_contracts(self):
        import mobile_reports
        import mobile_evidence
        from observations import observation
        usage = Path("src/bin/mobile-help.txt").read_text()
        actual = observation((0, usage, "", []))
        mobile_reports.verify("argv.0", actual)
        self.assertEqual(actual["out"], mobile_evidence.OUTPUT["help"])
        with self.assertRaises(ValueError):
            mobile_reports.verify("argv.0", observation((0, usage.replace("--observe-location", "--ignored"), "", [])))


    def test_xmp_observer_records_both_outcomes(self):
        # Collector control only. No synthetic row may enter a delivery journal.
        from unittest.mock import patch
        import edge_trials
        import stream_capture
        new = b"<synthetic/>"
        pipes = (b"trial output\n", b"")
        for name in ("empty", "managed"):
            for replace in (False, True):
                with self.subTest(name=name, replace=replace), \
                     patch.object(edge_trials.subprocess, "Popen") as launch, \
                     patch.object(stream_capture, "write") as journal:
                    child = launch.return_value.__enter__.return_value
                    child.poll.return_value = child.returncode = 0

                    def complete(*args, **kwargs):
                        root = Path(launch.call_args.kwargs["cwd"])
                        target = root/"out"/"asset.JPG.xmp"
                        self.assertEqual(target.read_bytes(), edge_trials.OLD[name])
                        if replace:
                            target.write_bytes(new)
                        return pipes

                    child.communicate.side_effect = complete
                    row = edge_trials.trial("synthetic-control", name, 1)
                    data = new if replace else edge_trials.OLD[name]
                    self.assertEqual(row["files"], {"asset.JPG.xmp": edge_trials.digest(data)})
                    self.assertEqual((row["out"], row["err"]), tuple(map(edge_trials.digest, pipes)))
                    self.assertEqual(journal.call_count, 2)
                    self.assertEqual(journal.call_args_list[0].args[3:], (row["out"], row["err"]))
                    self.assertEqual(journal.call_args_list[1].args[3], stream_capture.footprint(row,"edge",name,1))

    def test_xmp_observer_rejects_leaks_before_recording(self):
        from unittest.mock import patch
        import edge_trials
        import stream_capture
        read = Path.read_bytes
        markers = ("synthetic-first-canary", "synthetic-second-canary")
        with patch.multiple(edge_trials.network, secret=markers[0], second=markers[1]):
            for marker in map(str.encode, markers):
                for channel in ("out", "err", "file"):
                    with self.subTest(channel=channel), patch.object(edge_trials.subprocess, "Popen") as launch, \
                         patch.object(stream_capture, "write") as journal:
                        child = launch.return_value.__enter__.return_value
                        child.poll.return_value = child.returncode = 0
                        child.communicate.return_value = tuple(marker if part == channel else b"" for part in ("out", "err"))
                        injected = []

                        def observe(path):
                            if channel == "file" and launch.called and path == Path(launch.call_args.kwargs["cwd"])/"out"/"asset.JPG.xmp":
                                injected.append(True)
                                return marker
                            return read(path)

                        with patch.object(Path, "read_bytes", observe), self.assertRaisesRegex(AssertionError, "^private observation$"):
                            edge_trials.trial("synthetic-control", "empty", 1)
                        child.communicate.assert_called_once()
                        self.assertEqual(injected, [True] if channel == "file" else [])
                        journal.assert_not_called()

    def test_xmp_false_completion(self):
        from xmp_existing import check_outcome
        from delivery import gateway_log
        complete = gateway_log(["2026-01-01 00:00:00"]*6, action="xmp").encode()
        prefix = complete[:complete.rindex(b"2026-")]
        warning = b"2026-01-01 00:00:00 WARNING  Not overwriting XMP file\n"
        check_outcome(complete, False, False, "verified")
        check_outcome(prefix + warning, False, False, "preserved")
        check_outcome(prefix, False, False, "refused")
        for bad in (complete, prefix, complete + warning, prefix + warning*2,
                    prefix + warning + b"2026-01-01 00:00:00 INFO     Wrote XMP\n"):
            with self.assertRaises(AssertionError):
                check_outcome(bad, False, False, "preserved")
        for outcome in ("verified", "refused"):
            with self.assertRaises(AssertionError):
                check_outcome(prefix + warning, False, False, outcome)

    def test_watch_boundary(self):
        from option_matrix import watch_boundary
        t=b"2026-01-01 00:00:00 "
        start=t+b"DEBUG    Authenticating...\n"
        finish=t+b"INFO     All photos and videos have been downloaded\n"
        wait=t+b"INFO     Waiting for 1 sec...\n"
        for reference in (False,True):
            cycle=start+finish+wait*reference
            self.assertEqual(watch_boundary(cycle*2,reference),2)
            for raw in (cycle,cycle*2+start,cycle*2+t,cycle*2+finish,cycle*2+wait,
                        cycle*2+start+start+finish+wait*reference,(cycle*2)[:-1],(cycle*2).replace(t,b"x"*20)):
                self.assertEqual(watch_boundary(raw,reference),0)
        self.assertEqual(watch_boundary((start+finish)*2,True),0)

    def test_watch_interrupt_window(self):
        from unittest.mock import Mock, patch
        from option_matrix import communicate
        import signal
        start=b"2026-01-01 00:00:00 DEBUG    Authenticating...\n"
        finish=b"2026-01-01 00:00:00 INFO     All photos and videos have been downloaded\n"
        partial=start+finish+start
        complete=partial+finish
        for outcome in ("complete","late","race"):
            child=Mock(returncode=-signal.SIGINT)
            child.poll.side_effect=[None,-signal.SIGINT]
            child.communicate.side_effect=[
                subprocess.TimeoutExpired("watch",5,output=partial),
                subprocess.TimeoutExpired("watch",.01,output=complete),
                (complete+(start if outcome=="race" else b""),b"")]
            ticks=[0,5_000_000_000,6_000_000_000 if outcome=="late" else 5_010_000_000,5_030_000_000]
            with patch("option_matrix.time.monotonic_ns",side_effect=ticks):
                if outcome=="complete":
                    self.assertEqual(communicate(child,b"input",True),(complete,b"",[2,5,5010,20,-2]))
                else:
                    with self.assertRaises(AssertionError):
                        communicate(child,b"input",True)
            if outcome=="late":
                child.send_signal.assert_not_called()
                child.kill.assert_called_once()
            else:
                child.send_signal.assert_called_once_with(signal.SIGINT)
            self.assertEqual(child.communicate.call_args_list[1].args,(None,))

    def test_blocking_index_wait(self):
        from delivery import gateway_log
        clock = ["2026-01-01 00:00:00"]*5
        log = gateway_log(clock,action="pending")
        self.assertTrue(log.endswith("DEBUG    Library indexing state is RUNNING (attempt 1/15), retrying in 4s\n"))
        self.assertLess(len(log.encode()+b"Library has not finished indexing yet\n"),512)
        with self.assertRaises(ValueError):
            gateway_log(clock[:-1],action="pending")

    def test_incomplete_listing_budget(self):
        from delivery import gateway_log
        log = gateway_log(["2026-01-01 00:00:00"]*8,indexing=True)
        self.assertIn("Indexing (15 checks). List may be partial.",log.splitlines())
        self.assertLess(len(log.encode()),512)
        self.assertTrue(log.endswith("WARNING  Downloads done. Listing may be incomplete.\n"))
        self.assertNotIn("All photos and videos have been downloaded", log)

    def test_dry_run_never_claims_publication(self):
        from delivery import gateway_log
        log = gateway_log(["2026-01-01 00:00:00"]*7,action="dry")
        self.assertIn("INFO     [DRY RUN] Would download original",log)
        self.assertNotIn("Downloaded original",log)

    def test_directory_evidence(self):
        from capture import review_proof
        proof = (b"review controls complete\ninode matched 512 (7, 11) (7, 11) birth "
                 b"b'2026-01-01 00:00:00.000000001 +0000' b'2026-01-01 00:00:00.000000002 +0000'\n"
                 b"review isolated physical\n")
        self.assertNotIn("private",review_proof(b"private\n"+proof))
        for bad in (proof*2, proof+b"inode miss:", proof.replace(b"512",b"513"),
                    proof.replace(b"11",b"12",1), proof.replace(b"002",b"001"),
                    proof.replace(b"complete",b"incomplete"), proof.replace(b"physical",b"distinct")):
            with self.assertRaises(ValueError):
                review_proof(bad)

    def test_retention_contention_requires_each_result(self):
        from capture import retention_proof
        one = b" before 1 total 1 applied 1 http 200\n"
        rows = [b"retention-race " + name + one for name in
                (b"profiles", b"moved", b"single", b"single-independent")]
        rows.insert(2, b"retention-race owners before 2 total 2 applied 2 http 200,200\n")
        raw = b"".join(rows)
        retention_proof(raw)
        for bad in [raw + rows[0], raw.replace(rows[0], rows[1]),
                    raw.replace(b"before 1", b"before 2", 1), raw.replace(b"total 1", b"total 2", 1),
                    raw.replace(b"applied 2", b"applied 1"), raw.replace(b"200,200", b"200,409"),
                    *(raw.replace(row, b"") for row in rows)]:
            with self.assertRaises(ValueError):
                retention_proof(bad)

    def test_literal_forms_need_independent_complete_sequences(self):
        from option_fresh import check_form
        pinned = ["init", "complete", "accountLogin/com", "auth", "PUT-code", "POST-code", "trust", "accountLogin/com"]
        installed = [["POST", "init", 200], ["POST", "complete", 409], ["POST", "accountLogin", 200],
                     ["PUT", "securitycode", 200], ["POST", "securitycode", 200], ["GET", "trust", 200],
                     ["POST", "accountLogin", 200]]
        for reference, full in ((True, pinned), (False, installed)):
            partial = full[:-1]
            for form in ("base", 0, 1, 2):
                check_form(form, 0, full, reference, full)
                with self.assertRaisesRegex(AssertionError, "^invalid form schema$"):
                    check_form(form, 0, full, int(reference), full)
                with self.assertRaisesRegex(AssertionError, f"^FRESH_FORM {form} ok short {len(partial)}$"):
                    check_form(form, 0, partial, reference, partial)
                with self.assertRaisesRegex(AssertionError, f"^FRESH_FORM {form} exit1 match -$"):
                    check_form(form, 1, full, reference, full)
                if form != "base":
                    with self.assertRaises(AssertionError):
                        check_form(form, 0, full, reference, partial)

        for i, event in enumerate(installed):
            changed = copy.deepcopy(installed)
            changed[i][2] = float(event[2])
            for form in ("base", 0, 1, 2):
                reason = f"^FRESH_FORM {form} ok different {i}$"
                with self.assertRaisesRegex(AssertionError, reason):
                    check_form(form, 0, changed, False, changed)
                if form != "base":
                    with self.assertRaisesRegex(AssertionError, reason):
                        check_form(form, 0, installed, False, changed)
                    with self.assertRaisesRegex(AssertionError, reason):
                        check_form(form, 0, changed, False, installed)

        frame = b'  File "/private/tests/option_fresh.py", line 80, in check_form\n'
        marker = b"AssertionError: FRESH_FORM base exit1 short 2\n"
        for site in (reference_site, failure_site):
            self.assertTrue(site(frame+marker).endswith(", form base status exit1 sequence short first 2"))
            for bad in (marker*2, marker.replace(b"2", b"9"), marker.replace(b"2", b"2::error::private")):
                self.assertEqual(site(frame+bad), site(frame))

    def test_reference_diagnostics_cannot_echo_untrusted_strings(self):
        message=(b"helper password\nHELPER_FETCH 2 mirrors.edge.kernel.org 35\n"
                 b"HELPER_FETCH 3 other.invalid 35\nHELPER_FETCH 2 archive.ubuntu.com 35::error::token\n"
                 b"REFERENCE_STEP 29\nREFERENCE_STEP 19::error::secret\n")
        self.assertEqual(reference_site(message),"reference line 29 helper 2 mirrors.edge.kernel.org curl 35 TLS handshake")
        self.assertEqual(reference_site(b"secret"),"reference line unknown ")
        trace=(b'  File "/tmp/sensitive/tests/automation_study.py", line 189, in main\n'
               b'  File "/tmp/sensitive/tests/automation_auth.py", line 58, in browser\n'
               b'AssertionError: token\nREFERENCE_STEP 26\n')
        self.assertEqual(reference_site(trace),"reference line 26 frames automation_study:189 automation_auth:58")

    def test_isolated_stop_compiler(self):
        script = Path("ci/stop_compiler.sh").resolve()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ("ci", "tool", "vault"):
                (root/name).mkdir()
            (root/"ci/keyring.sh").write_text("""set -eu
export HOME=$PWD/vault
test -z "${RUSTUP_HOME+x}${CARGO_HOME+x}${RUSTUP_TOOLCHAIN+x}"
test "$(command -v rustc)" = "$PWD/tool/rustc"
rustc --version
""")
            def binary(name, command):
                path = root/name
                path.write_text("#!/bin/sh\n" + command + "\n")
                path.chmod(0o700)

            def run():
                env = dict(PATH=f"{root}:/usr/bin:/bin", HOME=work, RUSTUP_HOME="private",
                           CARGO_HOME="private", RUSTUP_TOOLCHAIN="wrong")
                return subprocess.run(["bash", script, "unused"], cwd=root, env=env, capture_output=True)

            binary("rustc", "exit 1")
            binary("rustup", 'test "$*" = "which --toolchain 1.91.1 rustc" || exit 1\necho "$PWD/tool/rustc"')
            binary("tool/rustc", 'test "$HOME" != "$PWD" || exit 1\necho "rustc 1.91.1 (test)"')
            result = run()
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"rustc 1.91.1 (test)\n", b""))
            binary("tool/rustc", "echo 'rustc 1.91.10 (private)'")
            for reason in ("version", "unavailable"):
                result = run()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr, f"STOP_COMPILER {reason}\n".encode())
                self.assertEqual(failure_site(result.stderr + b"STOP_COMPILER private\n"),
                                 f"package line unknown, stop compiler {reason}, frames ")
                binary("rustup", "echo private >&2; exit 1")
            trace = (b"rustup could not choose a version of rustc: private\n"
                     b'  File "/private/tests/stop_matrix.py", line 26, in exercise\n')
            self.assertEqual(failure_site(trace), "package line unknown, rustup selection failed, frames stop_matrix:26")

    def test_package_progress_preserves_capture(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from capture import PACKAGE_PHASES, package_diagnostics
        script = Path("ci/package.sh").read_text()
        before, after = script.split("bash ci/stop_compiler.sh")
        scripts = before + Path("tests/vault.sh").read_text() + after
        signals = [line.strip().split('"')[1][2:-2] + "\n" for line in scripts.splitlines()
                   if line.strip().startswith('printf "\\nPACKAGE_BEGIN ')]
        self.assertEqual(signals, [f"PACKAGE_BEGIN {phase}\n" for phase in PACKAGE_PHASES])
        noise = b"PACKAGE_BEGIN crate\nPACKAGE_BEGIN bindings::error::private\n\xff\n"
        raw = noise + "".join(signals).encode() + b"PACKAGE_BEGIN reports\nincomplete"
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            kept = package_diagnostics(io.BytesIO(raw))
        self.assertEqual(kept, raw)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "".join(f"package start {p}\n" for p in PACKAGE_PHASES))
        with self.assertRaises(ValueError):
            scan(kept, [b"private"])

    def test_package_failure_keeps_only_known_frame_numbers(self):
        message = (b'  File "/tmp/secret/tests/direct.py", line 812, in secret\n'
                   b'  File "/private/tests/policy_edges.py", line 199, in private\n'
                   b'  File "/private/tests/policy_edges_extra.py", line 1, in private\n'
                   b'  File "/private/tests/policy_edges.py", line 0, in private\n'
                   b'  File "/private/tests/policy_edges.py", line 12345, in private\n'
                   b'  File "/tmp/tests/secrets.py", line 124, in secret\n'
                   b'AssertionError: token\nPACKAGE_STEP 47\nPACKAGE_STEP 8::error::token\n')
        self.assertEqual(failure_site(message), "package line 47, frames direct:812 policy_edges:199")
        self.assertEqual(failure_site(b"secret"), "package line unknown, frames ")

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

    def test_emulator_budget_requires_three_passes(self):
        import itertools
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            revision=self.identity["sha"]
            with self.assertRaises(FileNotFoundError):
                gate.emulator_cases(root,revision)
            data=dict(version=2,memory={k:dict(beforeKiB=90,peakKiB=100,calls=250) for k in "AB"},
                      revision=revision,base=gate.BASE,abi="x86_64",warmup=50,samples=200,peakKiB=100)
            def series(i,state):
                blocks=[]
                for n in range(36):
                    role="B" if n>=12 and (n//2+i+n)%2 else "A"
                    slow=(role=="B" and state=="regression") or (state=="inconclusive" and n==0)
                    blocks.append([role,[2000 if slow else 1000]*200])
                return blocks
            def cases():
                (root/"device.json").write_bytes(gate.encode(data))
                return gate.emulator_cases(root,revision)
            for states in itertools.product(("pass","inconclusive","regression"),repeat=3):
                data["series"]=[series(i,state) for i,state in enumerate(states)]
                with self.subTest(states=states):
                    self.assertEqual(cases(),["device_budget"] if states==("pass",)*3 else [])
            data["series"]=[series(i,"pass") for i in range(3)]
            data["abi"]="arm64-v8a"
            with self.assertRaises(ValueError):
                cases()
            self.assertEqual(gate.budget.audit(data,revision,"arm64-v8a")["status"],"pass")
            data["abi"]="x86_64"
            data["series"].pop()
            with self.assertRaises(ValueError):
                cases()

    def test_real_producer_and_swaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root/"platform.log"
            data=dict(version=2,memory={k:dict(beforeKiB=90,peakKiB=100,calls=250) for k in "AB"},revision=self.identity["sha"],base=gate.BASE,abi="x86_64",warmup=50,samples=200,
                      peakKiB=100,series=[[["B" if i>=12 and (i//2+s+i)%2 else "A",[1000]*200]
                                           for i in range(36)] for s in range(3)])
            (root/"android-cloud.json").write_bytes(b"{}")
            (root/"device.json").write_bytes(gate.encode(data))
            log.write_text("PASS Isolated Android consumer of release AAR without network permission\nPASS Android direct HTTPS and Keystore restart with UniFFI\nPASS JVM Kotlin and direct UniFFI, disabled bridge and missing library\nPASS Android Kotlin and direct UniFFI on x86_64 with default-off and fallback\nPASS offline universal APK on x86_64 emulator, cold and reopened\nPASS Android Keystore restart, account switch, recovery, expiry and remote revocation\nPASS Chromium offline restart and CORS\nPASS Android projection and invalid input\nPASS WebView offline cache and CORS\nPASS Android replay, changes and integrity against Linux\n")
            raw = gate.encode(gate.evidence(root,"platform", self.identity))
            (root/"report.json").write_bytes(raw)
            needs = {"platform":{"result":"success", "outputs":{"digest":gate.digest(raw)}}}
            def read():
                return gate.consume(root, "platform", self.identity, needs)
            self.assertEqual(read(), ["android","android_vault","chromium","device_aar","device_budget","device_direct","device_ffi","jvm_ffi","offline_apk","replay_device","webview"])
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

    def test_security_level_and_provenance(self):
        import security
        commit = security.head()
        location = dict(physicalLocation=dict(artifactLocation=dict(uri="tests/webview/SessionProbe.java"),
                                              region=dict(startLine=34)))
        def report():
            rule = dict(id="r",properties={"security-severity":"5.9"})
            return dict(version="2.1.0",runs=[dict(tool=dict(driver=dict(name="CodeQL",rules=[rule])),
                invocations=[dict(executionSuccessful=True)],results=[dict(ruleId="r", locations=[location])])])
        def mutate(kind):
            doc=report()
            run=doc["runs"][0]
            if kind=="revision":
                run["versionControlProvenance"]=[dict(revisionId=commit),dict(revisionId="b"*40)]
            if kind=="level":
                run["results"][0]["level"]="error"
            if kind=="default":
                run["tool"]["driver"]["rules"][0]["defaultConfiguration"]=dict(level="error")
            if kind=="diagnostic":
                run["invocations"][0]["toolExecutionNotifications"]=[dict(level="error")]
            if kind=="failed":
                run["invocations"][0]["executionSuccessful"]=False
            return doc
        bad=("revision","level","default","diagnostic","failed")
        for kind in bad:
            with self.subTest(python=kind), self.assertRaises(ValueError):
                security.sarif(mutate(kind))
        for kind in ("revision","level","default","diagnostic","failed","location","missing"):
            with tempfile.TemporaryDirectory() as work:
                source=Path(work)/"sarif"
                source.mkdir()
                out=Path(work)/"blocked"
                doc=mutate(kind)
                hit=doc["runs"][0]["results"][0]
                hit["message"]={"text":"DO_NOT_EXPORT"}
                if kind=="location":
                    hit["locations"]=[]
                if kind!="missing":
                    (source/"java.sarif").write_bytes(gate.encode(doc))
                with self.assertRaises(ValueError):
                    security.collect(Path(work),True,out)
                failure=gate.decode((out/"blocked.json").read_bytes())
                self.assertFalse(failure["accepted"])
                self.assertEqual(failure["blocked"],[] if kind=="missing" else ["java"])
                if kind in ("level","default"):
                    self.assertEqual(failure["code"]["java"]["alerts"][0][2],"error")
                else:
                    self.assertEqual(failure["missing"],["java"])
                self.assertNotIn(b"DO_NOT_EXPORT", b"".join(x.read_bytes() for x in out.iterdir()))
        blocked=report()
        blocked["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"]="7.5"
        blocked["runs"][0]["results"][0]["message"]={"text":"DO_NOT_EXPORT"}
        captured=[]
        with self.assertRaises(ValueError):
            security.sarif(blocked,captured.append)
        self.assertEqual(captured[0]["alerts"][0][1],7.5)
        projection=security.render({"python":dict(captured[0],sha256="0"*64)},commit)
        self.assertNotIn(b"DO_NOT_EXPORT",projection)
        self.assertIn(commit.encode(),projection)
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            (folder/"sarif").mkdir()
            (folder/"leaks.json").write_text("[]")
            summary={k:dict(warnings=0,errors=0) for k in security.SCANS}
            (folder/"deny.jsonl").write_text(json.dumps(dict(type="summary",fields=summary)))
            for lang in security.LANGUAGES:
                doc=blocked if lang in ("actions","rust") else report()
                (folder/"sarif"/(lang+".sarif")).write_text(json.dumps(doc))
            out=folder/"diagnostics"
            with self.assertRaises(ValueError):
                security.collect(folder,diagnostic_root=out)
            result=json.loads((out/"blocked.json").read_text())
            self.assertEqual(result["blocked"],["actions","rust"])
            self.assertEqual(set(result["code"]),security.LANGUAGES)
            self.assertFalse(result["accepted"])
            self.assertNotIn("DO_NOT_EXPORT",str(result))
            security.check_projection(out,result,commit)
            test=subprocess.run(["node","ci/reconcile.cjs",folder/"sarif",out/"blocked.json"],
                env=dict(os.environ,EXPECTED_SHA=commit),capture_output=True)
            self.assertNotEqual(test.returncode,0)
            self.assertEqual(json.loads((out/"reconciliation.json").read_text()),security.reconciliation(result["code"],commit))
        clean=security.sarif(report())
        self.assertEqual(clean["revisionSource"],"checkout")
        self.assertEqual(clean["alerts"][0][2],"warning")
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            source=root/"original"
            source.mkdir()
            output=root/"jvm.json"
            def node(doc,row):
                # Bind to the altered input bytes, even when Python rejected the source.
                raw=gate.encode(doc)
                (source/"java.sarif").write_bytes(raw)
                code=dict(java=dict(row,sha256=gate.digest(raw)))
                (root/"review.sarif").write_bytes(security.render(code,commit))
                output.write_bytes(gate.encode(dict(code=code)))
                return subprocess.run(["node","ci/reconcile.cjs",source,output],capture_output=True,
                                      env={**os.environ,"EXPECTED_SHA":commit}).returncode
            self.assertEqual(node(report(),clean),0)
            proof=gate.decode((root/"reconciliation.json").read_bytes())["counts"]["java"]
            self.assertEqual(proof["revisionSource"],"checkout")
            for kind in bad:
                row=copy.deepcopy(clean)
                if kind=="revision":
                    row["revisionSource"]="sarif"
                if kind in ("level","default"):
                    row["alerts"][0][2]="error"
                with self.subTest(node=kind):
                    self.assertNotEqual(node(mutate(kind),row),0)
            self.assertNotEqual(node(report(),dict(clean,revisionSource="sarif")),0)
            note=report()
            note["runs"][0]["results"][0]["level"]="note"
            self.assertNotEqual(node(note,clean),0)
            note_row=security.sarif(note)
            self.assertEqual(node(note,note_row),0)
            other=gate.decode((root/"reconciliation.json").read_bytes())["counts"]["java"]
            self.assertNotEqual(proof["entries"],other["entries"])
            self.assertEqual(note_row["alerts"][0][1:3],[5.9,"note"])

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

    def test_scanner_disposition(self):
        import review
        from unittest.mock import patch
        sha=gate.security.head()
        self.assertTrue(review.fixture_context(sha))
        self.assertFalse(review.fixture_context("f"*40))
        with patch.object(review,"CONTEXT","f"*64):
            self.assertFalse(review.fixture_context(sha))
        row=dict(rules=120,findings=0,alerts=[],revisionSource="checkout")
        data=dict(repository=review.REPO,revision=sha,leaks=0,
                  code={k:copy.deepcopy(row) for k in review.RULES},
                  dependencies={k:dict(errors=0,warnings=0) for k in gate.security.SCANS})
        known=["java/android/missing-certificate-pinning",5.9,"warning",[[review.PROBE,34,review.SOURCE]]]
        data["code"]["java"].update(findings=1,alerts=[known])
        self.assertTrue(review.disposition(data,review.fixture_context))
        # Neither the optional reviewer nor a recomputed digest can override these.
        for change in [
            lambda d:d.update(leaks=1),lambda d:d.update(revision="f"*40),
            lambda d:d["dependencies"]["advisories"].update(warnings=1),
            lambda d:d["dependencies"].pop("licenses"),lambda d:d["code"].pop("actions"),
            lambda d:d["code"]["rust"].update(rules=1),
            lambda d:d["code"]["rust"].update(findings=1,alerts=[known]),
            lambda d:d["code"]["java"].update(findings=0,alerts=[]),
            lambda d:d["code"]["java"].update(findings=2,alerts=[known,known]),
        ]:
            bad=copy.deepcopy(data)
            change(bad)
            self.assertFalse(review.disposition(bad,review.fixture_context))
        for index,value in [(0,"unknown"),(1,7.0),(1,9.8),(2,"error"),(2,"note"),
                            (3,[[review.PROBE,33,review.SOURCE]]),(3,[[review.PROBE,34,"a"*64]]),
                            (3,[["src/main.java",34,review.SOURCE]])]:
            bad=copy.deepcopy(data)
            bad["code"]["java"]["alerts"][0][index]=value
            self.assertFalse(review.disposition(bad,review.fixture_context))
        with patch.object(review,"statement",return_value=data), patch.dict(os.environ,{},clear=True), \
             patch.object(review.http.client,"HTTPSConnection",side_effect=AssertionError("unexpected network")):
            self.assertTrue(review.check({},{}))
            os.environ["SECURITY_REVIEWER_ID"]=""
            self.assertTrue(review.check({},{}))
            for invalid in (" ","bad","0","123"):
                os.environ["SECURITY_REVIEWER_ID"]=invalid
                self.assertFalse(review.check({},{}))
            data["leaks"]=1
            os.environ["SECURITY_REVIEWER_ID"]=""
            self.assertFalse(review.check({},{}))
        self.assertIn("android_vault",gate.REQUIRE["security"].split())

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

    def test_comparison_requires_exact_coverage(self):
        import parity
        from observations import sample
        from copy import deepcopy
        rows=[]
        for key in parity.required()["automation"]:
            from outcomes import STAGES,expected
            status=expected("automation",key)
            if status is None:
                status=1
            rows.append(sample("automation",key,(status,b"out",b"err",["local"]), (status,b"out",b"err",["local"])))
            if key in STAGES:
                rows[-1]["events"]=[list(STAGES[key][1]) for _ in range(2)]
        self.assertEqual(parity.qualify(rows),["parity_automation"])
        self.assertEqual(parity.qualify(rows[:-1]),[])
        for name,value in (("code",2),("out","a"*64),("err","f"*64),("effects","1"*64)):
            altered=deepcopy(rows)
            altered[0]["candidate"][name]=value
            self.assertEqual(parity.qualify(altered),[])
        for invalid in [rows*2,[dict(rows[0],source="self")], [dict(rows[0],case="unknown")],
                        [dict(rows[0],candidate={"status":"pass"})]]:
            with self.assertRaises(ValueError):
                parity.qualify(invalid)

    def test_explicit_completion(self):
        import parity
        from observations import sample
        from outcomes import STAGES,expected
        from copy import deepcopy
        rows=[]
        for key in parity.required()["automation"]:
            code=expected("automation",key)
            result=(1 if code is None else code,"","",[])
            row=sample("automation",key,result,result)
            if key in STAGES:
                row["events"]=[list(STAGES[key][1]),list(STAGES[key][1])]
            rows.append(row)
        self.assertEqual(len(STAGES),9)
        self.assertEqual(parity.qualify(rows),["parity_automation"])
        for i,row in enumerate(rows):
            if row["case"] not in STAGES:
                continue
            for side in range(2):
                bad=deepcopy(rows)
                bad[i]["events"][side].pop(0)
                self.assertEqual(parity.qualify(bad),[])
            bad=deepcopy(rows)
            for name in ("reference","candidate"):
                bad[i][name]["code"]+=1
            self.assertEqual(parity.qualify(bad),[])
            bad=deepcopy(rows)
            del bad[i]["events"]
            with self.assertRaises(ValueError):
                parity.qualify(bad)

    def test_explicit_session_observations(self):
        import hashlib
        import json
        from mobile_positive import restored
        self.assertFalse(restored([]))
        self.assertTrue(restored([("private/zones/list",{})]))
        def check(**attrs):
            d=dict(session=False,range=0,upload=0,modify=0,**attrs)
            sha=hashlib.sha256(json.dumps(d,sort_keys=True).encode()).hexdigest()
            gate.parity.check_effects("storage.success",d,sha)
            return sha
        self.assertNotEqual(check(restore=False),check(restore=True))
        for args in ({},{"restore":None},{"restore":1},{"restore":"false"}):
            with self.assertRaises(ValueError):
                check(**args)

    def test_clocks_and_identity_fail_closed(self):
        import diagnostics
        from copy import deepcopy
        from observations import sample
        from unittest.mock import patch
        row=sample("automation","retry.success",(130,"","",[]),(130,"","",[]))
        proof=timed_sample(row)
        diagnostics.timed(row,proof)
        for field,value in (("delays",[999999999,1000000000]),("ticks",[1,2,1]),
                            ("ticks",[1,1]),("windows",[[1,2],[3,4]]),("probes",[])):
            with self.assertRaises(ValueError):
                diagnostics.timed(row,dict(proof,**{field:value}))
        for i in range(2):
            for side in range(2):
                for field,value in (("starts",[0,1]),("starts",[0,2,4]),("elapsed",1),
                                    ("streams",{}),("waits",[1])):
                    changed=deepcopy(proof)
                    changed["probes"][i][side][field]=value
                    with self.assertRaises(ValueError):
                        diagnostics.timed(row,changed)
        for side in ("candidate","reference"):
            for field,value in (("code",1),("effects","1"*64),("err","1"*64),("out","1"*64)):
                with patch.dict(row[side],{field:value}),self.assertRaises(ValueError):
                    diagnostics.timed(row,proof)
        original=Path.read_text
        def wrong(path,*args,**kwargs):
            raw=original(path,*args,**kwargs)
            return raw.replace("ferrylight-icloud","wrong") if path.name=="Cargo.lock" else raw
        with patch.object(Path,"read_text",wrong),self.assertRaises(ValueError):
            diagnostics.versions()

    def test_functional_is_separate_and_narrow(self):
        import compatibility as c
        logs=c.log_digests(0,1)
        stamp="1970-01-01 00:00:00 ERROR    "
        line=stamp+"unavailable\n"+stamp+"Error processing user alice, continuing with next user...\n"
        ref=dict(code=130,out=c.digest(line),err=c.digest(""),effects="1"*64)
        row=dict(group="automation",case="retry.success",reference=ref,candidate=ref.copy())
        check=lambda: c.compatible(row,logs,"1.2.3")
        self.assertTrue(check())
        row["candidate"]["out"]=c.digest(line.replace("00:00:00","00:00:01"))
        self.assertTrue(check())
        for changed in ("",line.replace("alice","bob"),line.replace("00:00:00","00:00:02"),
                        line.replace("ERROR","DEBUG"),line.splitlines()[0]+"\n",line+"secret"):
            row["candidate"]["out"]=c.digest(changed)
            self.assertFalse(check())
        for key,value in (("err",c.digest(line)),("effects","0"*64),("code",1)):
            row["candidate"]=dict(ref,**{key:value})
            self.assertFalse(check())
        ref.update(code=0,out=c.digest("version:0.0.1, commit sha:abcdefgh, commit timestamp:Fri Feb 13 23:31:30 2009 UTC\n"))
        row.update(group="options",case="--version.success",candidate=ref.copy())
        self.assertFalse(check())
        row["candidate"]["out"]=c.digest("ferrylight-icloud 1.2.3 (compatibility target icloudpd 1.36.2)\n")
        self.assertTrue(check())
        self.assertFalse(c.compatible(row,logs,"1.2.4"))
        row["case"]="--help.success"
        self.assertFalse(check())

    def test_ffi_diagnostic_integrity(self):
        from unittest.mock import patch
        import compare
        digests={"ping":"1"*64,"echo":"2"*64}
        data=dict(template=compare.TEMPLATE,cpu=3,series=[],traces=[],scheduling=[],control=[])
        for i in range(6):
            batch=[]
            for name,tier in compare.cohort(i):
                row=dict(digest=digests[name],name=name,tier=tier,samples=list(range(1,1001)),peak_KiB=8000)
                row["metrics"]=compare.metrics(row)
                batch.append(row)
            data["series"].append(batch)
            data["control"].append([dict(name=n,instrumented=False,passes=[
                dict(warmup=w,digest=digests[n],samples=[[10,0]]*1000) for w in (100,1200)]) for n in compare.trace_order(i)])
            data["scheduling"].append([dict(name=n,instrumented=True,passes=[
                dict(warmup=w,digest=digests[n],samples=[[10,5]]*1000) for w in (100,1200)]) for n in compare.trace_order(i)])
            data["traces"].append([dict(name=n,digest=digests[n],trace=[[10,8,0,0]]*1000)
                                   for n in compare.trace_order(i)])
        with patch.object(compare,"controls",return_value=digests):
            compare.audit_ffi(data,3)
            ctrl=data["control"][0][0]
            with patch.dict(ctrl, instrumented=True), self.assertRaises(ValueError):
                compare.audit_ffi(data,3)
            with patch.dict(ctrl["passes"][1],samples=[[1,1]]*1000), self.assertRaises(ValueError):
                compare.audit_ffi(data,3)
            warm=data["scheduling"][0][1]["passes"][1]
            for field,value in (("warmup",100),("digest","3"*64),("samples",[]),("samples",[[1,-1]]*1000)):
                with patch.dict(warm,{field:value}), self.assertRaises(ValueError):
                    compare.audit_ffi(data,3)
            traced=data["traces"][1][0]
            for field,value in (("name","ping"),("digest","3"*64),("trace",[]),("trace",[[1,-1,0,0]]*1000)):
                with patch.dict(traced,{field:value}), self.assertRaises(ValueError):
                    compare.audit_ffi(data,3)
            row=data["series"][1][0]
            for field,value in (("tier","unknown"),("digest","3"*64),("samples",[2]),("metrics",[0]*5)):
                with patch.dict(row,{field:value}), self.assertRaises(ValueError):
                    compare.audit_ffi(data,3)
            with self.assertRaises(ValueError):
                compare.audit_ffi(data,4)
            data["series"].pop()
            with self.assertRaises(ValueError):
                compare.audit_ffi(data,3)

    def test_synthetic_reachability_all_35(self):
        # Exercise the decision path without recording or uploading evidence.
        import parity
        from observations import sample
        import contextlib
        import io
        complete=set(" ".join(gate.REQUIRE.values()).split())
        rows=[]
        for group,keys in parity.required().items():
            complete.remove("parity_"+group)
            for key in keys:
                from outcomes import STAGES,expected
                status=expected(group,key)
                result=(status if status is not None else 2 if key.endswith(".error") else 0,b"result",b"",[key])
                rows.append(sample(group,key,result,result))
                if group=="automation" and key in STAGES:
                    rows[-1]["events"]=[list(STAGES[key][1]) for _ in range(2)]
        from unittest.mock import patch
        sha=self.identity["sha"]
        from observations import invocation,fingerprint
        gold={}
        for row in rows:
            key=row["case"]
            argv=[key.split(".")[0]]
            left=invocation(argv,key)
            right=invocation(["--mobile",*argv],key)
            row.update(revision=sha,runs=[left,right])
            import diagnostics
            if row["group"]=="automation" and key in diagnostics.TIMED:
                row["timing"]=timed_sample(row)
            if row["group"]=="options" and key=="--version.success":
                row["reference"],row["candidate"]=diagnostics.versions()
            if row["group"]=="mobile_cli":
                import mobile_reports as m
                if key in m.REPORTS:
                    row["candidate"]=m.expected(key)
                    row["reference"]=dict(row["candidate"],out="e"*64)
                elif key==m.IMAGE:
                    from test_mobile_reports import synthetic
                    row["jpeg"]=synthetic()
                    row["reference"]=m.jpeg(4761)
                    row["candidate"]=m.image(row["jpeg"])
                gold[key]=(argv,row["reference"],left)
        with tempfile.TemporaryDirectory() as work, patch.object(parity,"mobile_reference",return_value=gold):
            root=Path(work)
            def load(items):
                data=[dict(row,binding=fingerprint(row)) for row in items]
                (root/"comparisons.jsonl").write_bytes(b"\n".join(map(gate.encode,data)))
                return parity.cases(root,gate.decode,sha)
            flag=next(row for row in rows if row["case"]=="--username.success")
            second=next(row for row in rows if row["case"]=="-u.success")
            for bad in ([dict(rows[0],revision="b"*40)],
                        [dict(next(v for v in rows if v["case"]=="argv.0"),reference={})],
                        [dict(flag,runs=[flag["runs"][0]]*2)],
                        [dict(flag,runs=[dict(run,flags=[]) for run in flag["runs"]])],
                        [dict(flag,runs=[flag["runs"][0],dict(flag["runs"][1],inputs="0"*64)])],
                        [flag,dict(second,runs=[dict(r,flags=["-u"]) for r in flag["runs"]])]):
                with self.assertRaises(ValueError):
                    load(bad)
            version=next(r for r in rows if r["case"]=="--version.success")
            retry=next(r for r in rows if r["case"]=="retry.success")
            for bad in (dict(version,candidate=version["reference"]),dict(version,reference=version["candidate"]),
                        dict(retry,timing=None),dict(retry,timing=dict(retry["timing"],ticks=[1]))):
                with self.assertRaises(ValueError):
                    load([bad])
            with contextlib.redirect_stdout(io.StringIO()):
                cases=sorted(complete)+load(rows)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            def producer(root,job,who,needs):
                return cases if job=="preview" else []
            with patch.object(gate,"consume",producer), patch.object(gate,"identity",return_value=self.identity), \
                    patch.dict(os.environ,{"PRODUCERS":'{"delivery":{"result":"success"}}'}),patch.object(gate.sys,"argv",["gate.py"]), \
                    patch.object(gate.review,"check",return_value=True):
                self.assertEqual(gate.main(),0)
                self.assertEqual(out.getvalue().count("Regression checks passed "),35)
                for bad in ("{}", '{"delivery":{"result":"skipped"}}', '{"delivery":{"result":"failure"}}'):
                    os.environ["PRODUCERS"]=bad
                    self.assertEqual(gate.main(),1)
            for key,group in [("parity_"+g,g) for g in parity.required().keys()]+[
                    ("paired","performance"),("stable_cross","performance"),("device_budget","performance")]:
                self.assertEqual(gate.adjudicate([v for v in cases if v!=key],{}),[group])
            self.assertEqual(gate.adjudicate(cases,gate.GAPS),["security"])
        for identity in ("sha","run","attempt","repository"):
            with self.assertRaises(ValueError):
                self.verify(identity={**self.identity,identity:"stale"})

    def test_delivery_separate_from_regressions(self):
        import delivery
        gateway={"gateway."+op for op in delivery.REQUIRED["gateway"].split()}
        self.assertIn("direct.login",delivery.missing(gateway))
        self.assertIn("commands.mobile_cli",delivery.missing(gateway))
        with self.assertRaises(ValueError):
            delivery.missing({"login_https","parity_options"})
        with self.assertRaises(ValueError):
            delivery.gateway({"passed":True},self.identity["sha"],None)

    def test_fixed_sample_size(self):
        row={"samples":list(range(1,5001)),"peak_KiB":100}
        self.assertEqual(gate.compare.metrics(row,5)[:3],[2500,4750,4950])
        with self.assertRaises(ValueError):
            gate.compare.metrics(row)
        row["samples"].pop()
        with self.assertRaises(ValueError):
            gate.compare.metrics(row,5)

    def test_dedicated_monitor(self):
        import dedicated
        self.assertEqual(dedicated.cores("1,3-4"), {1,3,4})
        plan = dict(cpu=1,observer=0,khz=1000,max_mC=75000)
        data = [dict(t=(i+1)*10**9, stage="paired" if i<2 else "cross", limited=0, temp=[38000],
                     khz=[1000]*3, cores={"1":[0,[i]*7+[0]],"2":[0,[0]*8]}) for i in range(4)]
        dedicated.inspect_samples(data,plan,[1,2])
        for bad in [dict(t=99*10**9),dict(limited=1),dict(temp=[80000]),dict(khz=[1000,1000,900]),
                    dict(cores={}),dict(stage="paired")]:
            with self.assertRaises(ValueError):
                dedicated.inspect_samples(data[:-1]+[dict(data[-1],**bad)],plan,[1,2])
        for cpu,index in (("1",7),("2",0)):
            bad=copy.deepcopy(data)
            bad[-1]["cores"][cpu][1][index]=1
            with self.assertRaises(ValueError):
                dedicated.inspect_samples(bad,plan,[1,2])
        bad=copy.deepcopy(data)
        bad[-1]["cores"]["1"][0]=1
        with self.assertRaises(ValueError):
            dedicated.inspect_samples(bad,plan,[1,2])

    def test_balanced_process_order(self):
        names = gate.compare.ORDER
        runs = [gate.compare.order(i) for i in range(len(names))]
        for row in runs:
            self.assertCountEqual(row, names)
        for column in zip(*runs, strict=True):
            self.assertCountEqual(column, names)
        self.assertCountEqual(
            [pair for row in runs for pair in zip(row, row[1:])],
            [(a, b) for a in names for b in names if a != b])

    @unittest.skipUnless(os.path.exists("/proc/self/status"), "Linux timing sandbox")
    def test_offline_exec(self):
        # Exercise a separate interpreter after exec. Never connect to a destination.
        import sys
        command = """import errno, socket
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
    try:
        socket.socket(family)
    except PermissionError as exc:
        assert exc.errno == errno.EPERM
    else:
        raise SystemExit(1)
"""
        launcher = ("import sys, os, offline_timing; offline_timing.restrict(); "
                    "os.execv(sys.executable, [sys.executable, '-c', sys.argv[1]])")
        subprocess.run([sys.executable, "-B", "-c", launcher, command], cwd="ci", check=True)

    def test_cross_noise_and_trace(self):
        runs=[[dict(name=name,metrics=[1]*5) for name in gate.compare.ORDER] for _ in range(6)]
        self.assertEqual(gate.compare.instability(runs),[])
        for i,key in enumerate(("p50","p95","p99","throughput","peak")):
            runs[0][0]["metrics"][i]=2
            self.assertEqual(gate.compare.instability(runs)[0][:2],("rust",key))
            runs[0][0]["metrics"][i]=1
        tail=gate.compare.rust_tail
        rows=[dict(digest=tail.EXPECTED,samples=[1]*1000,trace=[[1,0,0,0]]*1000) for _ in range(6)]
        tail.audit(rows)
        self.assertEqual(tail.summary(rows)["slow_count"],60)
        long=[dict(digest=tail.PAIRED,samples=[1]*4949+[2]*51,trace=[[1,0,0,0]]*4949+[[1,1,1,0]]*51) for _ in range(6)]
        self.assertEqual(tail.summary(long,paired=True),dict(slow_count=300,p99_cv=0,cpu99_cv=0,slow_off_cpu=300,
                                                             slow_switch=300,slow_fault=300,minor_per_process=[51]*6,
                                                             major_per_process=[0]*6))
        for wrong,paired in ((rows,True),(long,False),([dict(r,digest=tail.EXPECTED) for r in long],True),
                             ([dict(r,trace=r["trace"][:-1]) for r in long],True)):
            with self.assertRaises(ValueError):
                tail.audit(wrong,paired=paired)
        for change in (lambda d:d.pop(),lambda d:d[0].update(digest="wrong"),
                       lambda d:d[0]["trace"].pop(),lambda d:d[0]["trace"][0].__setitem__(1,-1)):
            bad=copy.deepcopy(rows)
            change(bad)
            with self.assertRaises(ValueError):
                tail.audit(bad)

    def test_preview_requires_exact_restart_passes(self):
        from unittest.mock import patch
        names=("client::direct::restart::execute_trash_reopens_after_delivery_and_storage_faults",
               "client::direct::restart::execute_trash_reopens_after_post_apply_save_faults")
        fence=next(i for i,s in enumerate(Path("src/lib.rs").read_text().splitlines(),1) if s.startswith("/// ```"))
        doc=f"src/lib.rs - read_page (line {fence})"
        def section(*tests):
            n=len(tests)
            return (f"\nrunning {n} test"+("s" if n!=1 else "")+"\n"+
                    "".join(f"test {name} ... ok\n" for name in tests)+
                    f"\ntest result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n")
        library=section(*names)
        tail=section()+section(doc)
        good=library+tail
        self.assertEqual(list(map(len,gate.rust_sections(good))),[2,0,1])
        for broken in (good.replace("2 passed; 0 failed; 0 ignored","0 passed; 0 failed; 2 ignored"),
                       good.replace("running 0 tests","running 1 test"), good.replace("0 failed","2 failed"),
                       good.replace("1 passed","0 passed"),good[:good.rindex("test result:")]):
            with self.assertRaises(ValueError):
                gate.rust_sections(broken)
        with self.assertRaises(ValueError):
            gate.rust_passes(good)  # all other targets missing
        # Exercise the real inventory independently of the small parser cases.
        targets=gate.rust_targets()
        restart=names
        self.assertTrue(set(restart)<=set(targets[0]))
        self.assertIn("transfer::directory::linux::tests::pinned_root_survives_replacement",targets[0])
        self.assertIn("client::direct::media::files::safety::review_tests::generation_identity",targets[0])
        self.assertIn("tests::offset_boundaries",targets[1])
        self.assertIn("refuse_out_of_bounds_offsets_and_mismatched_evidence",targets[-1])
        full=[section(*group) for group in targets]+[section(doc)]
        good_log="".join(full)
        gate.rust_passes(good_log)
        # Keep sizes, totals and leaf names intact. Change only the module
        # path, then move one successful test across targets without changing section sizes.
        with patch.object(gate,"rust_targets",return_value=targets):
            for group in targets:
                for name in group:
                    wrong="foreign::"+name.split("::")[-1]
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        gate.rust_passes(good_log.replace(f"test {name} ...",f"test {wrong} ...",1))
            for i,group in enumerate(targets):
                if not group:
                    continue
                j=next(k for k in range(len(targets)) if k!=i and targets[k])
                moved=full.copy()
                moved[i]=section(targets[j][0],*group[1:])
                moved[j]=section(group[0],*targets[j][1:])
                with self.subTest(target=i), self.assertRaises(ValueError):
                    gate.rust_passes("".join(moved))
        for i in range(len(full)):
            with self.assertRaises(ValueError):
                gate.rust_passes("".join(full[:i]+full[i+1:]))
        with patch.object(gate,"rust_targets",return_value=[sorted(restart),["other"]]):
            gate.rust_passes(library+section("other")+section(doc))
            with self.assertRaises(ValueError):
                gate.rust_passes(section(names[0],"other")+section(names[1])+section(doc))
        with patch.object(gate,"rust_targets",return_value=[sorted(restart),[]]):
            self.assertEqual(gate.rust_passes(good),[*names,doc])
            for i,name in enumerate(names):
                other=names[1-i]
                for bad in (section(other),section(other,"other::"+name),section(other,name+"_extra"),
                            section(other,name.split("::")[-1]),section(*names,name),section(other)+section(name),
                            library.replace(name+" ... ok",name+" ... ignored").replace("2 passed","1 passed").replace("0 ignored","1 ignored")):
                    with self.assertRaises(ValueError):
                        gate.rust_passes(bad+tail)
            for bad in ("",good.rstrip(),good+section("extra"),tail+library,good+library,
                        library+section("x")+section("x")+section(doc),
                        good.replace("2 passed; 0 failed; 0 ignored","0 passed; 0 failed; 2 ignored"),
                        good.replace("running 2","running 3"),good.replace("running 0 tests","running 0 test"),
                        good.replace("0 measured","1 measured"),good.replace("0 filtered","1 filtered"),
                        good.replace("0 failed","1 failed"),good.replace("1 passed","0 passed"),
                        good.replace("... ok","... ignored",1),good.replace("... ok","... FAILED",1),
                        good.replace("running 2 tests",""),good.replace("running 0 tests","running 0 tests\nrunning 0 tests"),
                        good[:good.rindex("test result:")],good+"running 0 tests\n",good+"test stray ... ok\n"):
                with self.assertRaises(ValueError):
                    gate.rust_passes(bad)

    def test_incomplete_or_duplicate(self):
        with self.assertRaises(ValueError):
            gate.coverage(["one","one"],{"one","two"})
        self.assertFalse(gate.coverage(["one"],{"one","two"}))
        self.assertFalse(gate.coverage([],set()))
        self.assertTrue(gate.coverage(["one","two"],{"one","two"}))


if __name__=="__main__":
    unittest.main()
