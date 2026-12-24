"""Recompute acceptance from the current workflow's anchored producer artifacts."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib
import review
import delivery
import acceptance
import security
import compare

from contracts import FUZZ, REQUIRE, GAPS, PACKAGE, REFERENCE

sys.path.insert(0, str(Path("tests").resolve()))
import paired
import parity
from offline import budget

BASE = "781d0d9e6de5c9c14fc67b740839247524f35e2a"
CRATE = "ferrylight-icloud-0.1.0"
FILES = {
    "jvm-scan": {"jvm.json", "review.sarif", "reconciliation.json"},
    "cross": {"runtime.json","ffi-cost.json","diagnostics.json","rust-trace.json"},
    "security": {"security.json", "review.sarif", "reconciliation.json"},
    "preview": {"policy-stops.json","adp-witness.json","automation-reference.json","automation-installed.json","policy-reference.json","policy-installed.json","policy-links.json","policies.json","option-reference.json","option-installed.json","mobile-installed.json","direct.json","cloud.bin","download.bin","fetch.bin","delivery.json","comparisons.jsonl","fuzz.log", "rust.log", "package.log", "reference.log", "COMMIT", "SHA256SUMS", CRATE+".crate"},
    "performance": {"paired.json", "revisions.txt", "control-trace.json"},
    "platform": {"platform.log","device.json","android-cloud.json"},
}


def require(condition):
    if not condition:
        raise ValueError("invalid or incomplete evidence")


def encode(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def verify(raw, anchor, identity, job):
    require(digest(raw) == anchor)
    report = decode(raw)
    require(report["identity"] == identity and report["job"] == job)
    require(encode(report) == raw)
    return report


def coverage(actual, required):
    require(len(set(actual)) == len(actual))
    return bool(required) and required.issubset(actual)


def inventory():
    rows = [line.split(" | ") for line in Path("docs/contract.md").read_text().splitlines() if " | " in line][1:]
    options = Path("docs/options.md").read_text().splitlines()[7:]
    require(len(rows) == len(REQUIRE) == 35 and len(options) == 66 and set(GAPS) <= set(REQUIRE))
    require(set(r[0] for r in rows) == set(REQUIRE))
    surfaces = [line.split("|")[1].strip() for line in Path("docs/delivery.md").read_text().splitlines() if line.startswith("| ")][1:]
    require(sorted(surfaces)==sorted(REQUIRE))
    for group, _, _, _, _, local, remaining in rows:
        paths = re.findall(r"\]\(\.\./([a-z0-9_./-]+)\)", local)
        require(paths and remaining and REQUIRE[group].split())
        require(all(Path(p).is_file() and ".." not in Path(p).parts and not Path(p).is_absolute() for p in paths))


def check_manifest(content):
    # Reconstruct the approved normalized manifest for this single-package crate.
    # This binds Cargo's operative build settings as well as Cargo.toml.orig.
    expected = tomllib.loads(Path("Cargo.toml").read_text())
    expected["package"].update(build=False,autolib=False,autobins=False,autoexamples=False,
                               autotests=False,autobenches=False,readme="README.md")
    expected["lib"] = dict(name="ferrylight_icloud",path="src/lib.rs")
    for kind,folder in (("bin","src/bin"),("test","tests"),("example","examples")):
        expected[kind] = [dict(name=p.stem,path=str(p)) for p in sorted(Path(folder).glob("*.rs"))]
    for section in [expected,*expected["target"].values()]:
        for name,value in section["dependencies"].items():
            if isinstance(value,str):
                section["dependencies"][name] = dict(version=value)
    require(encode(tomllib.loads(content.decode()))==encode(expected))


def archive(root, sha):
    name = CRATE + ".crate"
    require((root/"COMMIT").read_bytes() == (sha+"\n").encode())
    sums = "".join(f"{digest((root/p).read_bytes())}  {p}\n" for p in ("COMMIT", name))
    require((root/"SHA256SUMS").read_text() == sums)
    with tarfile.open(root/name, "r:gz") as tar:
        seen = set()
        size = 0
        for item in tar:
            size += item.size
            require(item.isfile() and item.name.startswith(CRATE+"/") and ".." not in Path(item.name).parts)
            require(item.name not in seen and size < 16*1024*1024)
            seen.add(item.name)
            path = item.name[len(CRATE)+1:]
            content = tar.extractfile(item).read()
            if path == ".cargo_vcs_info.json":
                require(decode(content)["git"] == {"sha1": sha})
            elif path == "Cargo.toml":
                check_manifest(content)
            else:
                source = "Cargo.toml" if path == "Cargo.toml.orig" else path
                require(not Path(source).is_absolute() and Path(source).read_bytes() == content)
        expected = {"Cargo.lock", "Cargo.toml", "Cargo.toml.orig", ".cargo_vcs_info.json", "tests/sdk.py"}
        expected.update({"tests/support/stop.rs","tests/direct.lock","tests/pattern.mp4","clients/subtle-LICENSE","clients/Ferrylight.kt","clients/options.json","tests/KotlinConsumer.kt"})
        expected.update(str(p) for p in Path("clients").glob("*.py"))
        for folder in ("src","examples","tests"):
            expected.update(str(p) for p in Path(folder).rglob("*.rs"))
        expected.update(str(p) for p in Path("tests").glob("*.py"))
        require({CRATE+"/"+p for p in expected} <= seen)


def transcript(path, table):
    passed = [line[5:] for line in path.read_text().splitlines() if line.startswith("PASS ")]
    require(sorted(passed) == sorted(table.values()))
    return list(table)


def fuzz_cases(log):
    counts = re.findall(r"^edges=(\d+) seeds=(\d+) initial=(\d+)$", log.read_text(), re.M)
    require(len(counts) == 1)
    edges, seeds, initial = map(int, counts[0])
    require(edges > initial > 0 and 1 < seeds <= 4096)
    return transcript(log, FUZZ)


def emulator_cases(root,sha):
    result=budget.audit(decode((root/"device.json").read_bytes()),sha,"x86_64")
    states=[row["status"] for row in result["series"]]
    require(len(states)==3 and all(s in ("pass","inconclusive","regression") for s in states))
    if sys.argv[1:2]==["record"]:
        print("x86_64 emulator measured",states,"budget",result["status"],"physical arm64 unmeasured")
    return ["device_budget"] if result["status"]=="pass" and states==["pass"]*3 else []


def cases(root, job, sha):
    if job == "cross":
        runtime = decode((root/"runtime.json").read_bytes())
        compare.jitter.audit(decode((root/"diagnostics.json").read_bytes()),runtime["preflight"]["cpu"])
        compare.rust_tail.audit(decode((root/"rust-trace.json").read_bytes()))
        result=compare.audit(runtime)
        compare.audit_ffi(decode((root/"ffi-cost.json").read_bytes()),runtime["preflight"]["cpu"])
        return result
    if job in ("jvm-scan", "security"):
        data = decode((root/("jvm.json" if job=="jvm-scan" else "security.json")).read_bytes())
        security.check_projection(root, data, sha)
        require(decode((root/"reconciliation.json").read_bytes()) == security.reconciliation(data["code"],sha))
        return (security.audit_jvm if job=="jvm-scan" else security.audit)(data)
    if job == "performance":
        driver = digest(Path("examples/measure.rs").read_bytes())
        require((root/"revisions.txt").read_text().splitlines() == [BASE, sha, driver+"  examples/measure.rs"])
        compare.rust_tail.audit(decode((root/"control-trace.json").read_bytes()),paired=True)
        paired.audit(decode((root/"paired.json").read_bytes()))
        return ["paired"]
    if job == "platform":
        return emulator_cases(root,sha) + transcript(root/"platform.log", {"device_aar":"Isolated Android consumer of release AAR without network permission","device_direct":"Android direct HTTPS and Keystore restart with UniFFI","jvm_ffi":"JVM Kotlin and direct UniFFI, disabled bridge and missing library", "device_ffi":"Android Kotlin and direct UniFFI on x86_64 with default-off and fallback", "offline_apk":"offline universal APK on x86_64 emulator, cold and reopened","android_vault":"Android Keystore restart, account switch, recovery, expiry and remote revocation", "chromium":"Chromium offline restart and CORS", "android":"Android projection and invalid input", "webview":"WebView offline cache and CORS", "replay_device":"Android replay, changes and integrity against Linux"})
    archive(root, sha)
    import mobile_evidence
    native=decode((root/"direct.json").read_bytes())
    delivery.direct(native,sha,root/(CRATE+".crate"))
    mobile_evidence.validate(decode((root/"mobile-installed.json").read_bytes()),native)
    import option_audit
    option_audit.check(root,native,decode)
    delivery.gateway(decode((root/"delivery.json").read_bytes()),sha,root/(CRATE+".crate"))
    rust = (root/"rust.log").read_text()
    names = re.findall(r"^test (\S+) \.\.\. ok$", rust, re.M)
    require("FAILED" not in rust and "test result: ok." in rust)
    external = set(FUZZ) | set(PACKAGE) | set(REFERENCE) | {"parity_mobile_cli","parity_options","parity_automation","stable_cross", "device_budget", "jvm_scan", "four_runtimes", "security_reports", "device_aar","device_direct","device_ffi", "jvm_ffi", "archive", "offline_apk", "android_vault", "android", "chromium", "webview", "replay_device", "paired", "reference_scan", "package_scan"}
    required = set(" ".join(REQUIRE.values()).split()) - external
    require(coverage(names, required) and not external.intersection(names))
    package = dict(PACKAGE, package_scan="package diagnostic containment")
    reference = dict(REFERENCE, reference_scan="reference diagnostic containment")
    return parity.cases(root,decode,sha) + fuzz_cases(root/"fuzz.log") + names + ["archive"] + transcript(root/"package.log", package) + transcript(root/"reference.log", reference)


def identity():
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(sha == os.environ["EXPECTED_SHA"])
    return dict(sha=sha, repository=os.environ["GITHUB_REPOSITORY"], run=os.environ["GITHUB_RUN_ID"],
                attempt=os.environ["GITHUB_RUN_ATTEMPT"])


def evidence(root, job, who):
    names=FILES[job].copy()
    extra=acceptance.FILES.get(job)
    if extra and (root/extra).exists():
        names.add(extra)
    require({p.name for p in root.iterdir()} - {"report.json"} == names)
    hashes = {}
    for name in names:
        path = root/name
        require(not path.is_symlink() and path.is_file() and path.stat().st_size < 16*1024*1024)
        hashes[name] = digest(path.read_bytes())
    return dict(identity=who, job=job, files=hashes, cases=sorted(cases(root, job, who["sha"])))


def consume(root, job, who, needs):
    require(needs[job]["result"] == "success")
    raw = (root/"report.json").read_bytes()
    report = verify(raw, needs[job]["outputs"]["digest"], who, job)
    if job == "preview":
        require(report["files"]["adp-witness.json"] == needs[job]["outputs"]["adp"])
    require(report == evidence(root, job, who))
    return report["cases"]


def main():
    inventory()
    if sys.argv[1:] == ["--check"]:
        return 0
    if sys.argv[1:2] == ["record"]:
        job, path = sys.argv[2:]
        root = Path(path)
        raw = encode(evidence(root, job, identity()))
        (root/"report.json").write_bytes(raw)
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("digest="+digest(raw), file=out)
        return 0
    actual, invalid, roots = [], [], {}
    for job in FILES:
        try:
            who = identity()
            root = Path("evidence") / f"{job}-{who['sha']}-{who['attempt']}"
            actual.extend(consume(root, job, who, decode(os.environ["PRODUCERS"])))
            roots[job] = root
        except (ValueError, KeyError, TypeError, IndexError, OSError, tarfile.TarError, OverflowError) as err:
            print("Rejected", job, type(err).__name__)
            invalid.append(job)
    gaps = dict(GAPS)
    if {"preview", "security", "jvm-scan", "platform"} <= roots.keys() and "android_vault" in actual:
        try:
            if review.check(who, roots):
                del gaps["security"]
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, review.http.client.HTTPException):
            print("Independent review unavailable")
    pending = adjudicate(actual,gaps)
    if decode(os.environ["PRODUCERS"]).get("delivery",{}).get("result") != "success":
        print("Release blocked: required installed product delivery failed or unavailable")
        invalid.append("delivery")
    return int(bool(invalid or pending))


def adjudicate(actual,gaps):
    pending=[]
    for group, rule in REQUIRE.items():
        required=set(rule.split())
        if not coverage(actual,required) or group in gaps:
            pending.append(group)
            print(group, sorted(required-set(actual)),gaps.get(group,""))
        else:
            print("Regression checks passed",group)
    print("Missing regression groups:",len(pending),", ".join(pending))
    return pending


if __name__ == "__main__":
    sys.exit(main())
