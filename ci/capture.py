"""Contain both diagnostic streams and emit only a checked, fixed transcript."""
import base64
from concurrent.futures import ThreadPoolExecutor
import os
import re
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile

from contracts import PACKAGE, REFERENCE


def scan(data, markers):
    for marker in markers:
        for encoded in (marker, base64.b64encode(marker), marker.hex().encode(),
                        b"".join(b"\\u%04x" % c for c in marker)):
            if encoded in data:
                raise ValueError("synthetic credential escaped")


def failure_site(stderr):
    # Extract only line numbers in known scripts, never exception or source text.
    known = ("retention_race", "review_controls", "review_backup", "direct", "delivery", "installed", "mobile_contract", "network",
             "batch", "mirror", "unsupported", "cloud", "vault_pair", "option_runs", "option_fresh", "option_installed", "policy_pairs", "policy_direct", "policy_edges", "stop_matrix", "adp_observer", "option_reference", "automation_study", "automation_auth", "sdk", "mcp")
    scripts = "|".join(known)
    sites = re.findall(r'^  File "[^"\n]*/tests/(' + scripts + r')\.py", line ([1-9][0-9]{0,3}), in ',
                       stderr.decode("utf8", "replace"), re.MULTILINE)
    phases = re.findall(rb'^PACKAGE_STEP ([1-9][0-9]{0,2})$', stderr, re.MULTILINE)
    step = phases[-1].decode() if phases else "unknown"
    errors = re.findall(rb"^STOP_COMPILER (unavailable|version)$", stderr, re.MULTILINE)
    if errors:
        step += ", stop compiler " + errors[-1].decode()
    elif any(name == "stop_matrix" for name, _ in sites) and b"rustup could not choose a version of rustc" in stderr:
        step += ", rustup selection failed"
    # Only the fixed categories from the failing fresh-form check may escape.
    forms = re.findall(rb"^AssertionError: FRESH_FORM (base|[012]) (ok|exit1|exit2|other|signal|invalid) "
                       rb"(match|short|long|different) (-|[0-8])$", stderr, re.MULTILINE)
    detail = ""
    if len(forms) == 1 and sites and sites[-1][0] == "option_fresh":
        index, code, sequence, first = forms[0]
        if (sequence == b"match") == (first == b"-") and (code, sequence) != (b"ok", b"match"):
            detail = f", form {index.decode()} status {code.decode()} sequence {sequence.decode()}"
            if first != b"-":
                detail += f" first {int(first)}"
    return "package line " + step + ", frames " + " ".join(f"{name}:{line}" for name,line in sites[-5:]) + detail


def reference_site(stderr):
    lines=re.findall(rb"^REFERENCE_STEP ([1-9][0-9]{0,2})$",stderr,re.MULTILINE)
    line=lines[-1].decode() if lines else "unknown"
    detail=[]
    for index,mirror,status in re.findall(
            rb"^HELPER_FETCH ([1-9][0-9]?) (mirrors[.]edge[.]kernel[.]org|archive[.]ubuntu[.]com) ([1-9][0-9]{0,2})$",
            stderr,re.MULTILINE):
        phase="TLS handshake" if status==b"35" else "download"
        detail.append(f"helper {int(index)} {mirror.decode()} curl {int(status)} {phase}")
    frames=failure_site(stderr).split(", frames ",1)[1]
    return "reference line "+line+" "+" ".join(detail[-2:] + (["frames "+frames] if frames else []))


def review_proof(stdout):
    """Only numeric filesystem observations may cross the capture boundary."""
    stamp = rb"b'(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} \+0000)'"
    pair = rb"\(([0-9]{1,20}), ([0-9]{1,20})\)"
    found = re.findall(rb"^inode matched ([1-9][0-9]{0,2}) "+pair+b" "+pair+b" birth "+stamp+b" "+stamp+b"$",
                       stdout, re.MULTILINE)
    lines = stdout.splitlines()
    if (len(found)!=1 or stdout.count(b"inode matched ")!=1 or b"inode miss:" in stdout
            or lines.count(b"review isolated physical")!=1 or lines.count(b"review controls complete")!=1):
        raise ValueError("missing or ambiguous directory evidence")
    attempt,dev,ino,next_dev,next_ino,old,new = found[0]
    if int(attempt)>512 or (dev,ino)!=(next_dev,next_ino) or old==new:
        raise ValueError("invalid physical reuse")
    return "physical reuse " + " ".join(field.decode("ascii") for field in found[0])


def retention_proof(stdout):
    rows = [line for line in stdout.splitlines() if line.startswith(b"retention-race ")]
    expected = []
    for case in (b"profiles", b"moved", b"owners", b"single", b"single-independent"):
        counts = (b"before 2 total 2 applied 2 http 200,200" if case == b"owners"
                  else b"before 1 total 1 applied 1 http 200")
        expected.append(b"retention-race " + case + b" " + counts)
    if rows != expected:
        raise ValueError("missing or inconsistent retention contention evidence")


# Diagnostics only. Never copy child bytes into the runner log.
PACKAGE_PHASES = (
    "bindings crate install dependencies sdk mobile network xmp gallery watch batch "
    "host kotlin keyring race backup inode options automation direct delivery installed cloud vault reports"
).split()


def package_diagnostics(stream):
    raw = bytearray()
    pending = iter(PACKAGE_PHASES)
    phase = next(pending)
    for line in stream:
        raw.extend(line)
        if phase and line == f"PACKAGE_BEGIN {phase}\n".encode():
            print("package start", phase, file=sys.stderr, flush=True)
            phase = next(pending, None)
    return bytes(raw)


def run_stage(stage, env):
    args = ["bash", f"ci/{stage}.sh"]
    if stage != "package":
        return subprocess.run(args, env=env, capture_output=True)
    # Drain both pipes concurrently and retain both in full for scan().
    with subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        with ThreadPoolExecutor(max_workers=1) as pool:
            stdout = pool.submit(child.stdout.read)
            stderr = package_diagnostics(child.stderr)
            return subprocess.CompletedProcess(args, child.wait(), stdout.result(), stderr)


def capture(stage):
    table = {"reference":REFERENCE, "package":PACKAGE}[stage]
    markers = {key:secrets.token_hex(16) for key in ("FL_FIRST", "FL_SECOND", "FL_VAULT")}
    values = [v.encode() for v in markers.values()]
    result = run_stage(stage, {**os.environ, **markers})
    scan(result.stdout, values)
    scan(result.stderr, values)
    if result.returncode:
        # Never pass arbitrary diagnostics or command escapes through to the runner.
        if stage == "package":
            if b"inode miss: no match in 512 allocations" in result.stdout:
                print("No physical reuse in 512 allocations",file=sys.stderr)
            print(failure_site(result.stderr), file=sys.stderr)
        else:
            print(reference_site(result.stderr),file=sys.stderr)
        sys.exit(f"{stage} failed with status {result.returncode}. Reproduce with bash ci/{stage}.sh")
    if stage == "reference":
        scan(Path("target/comparisons.jsonl").read_bytes(), values)
    if stage == "package":
        root = Path("target") / ("preview-" + os.environ["EXPECTED_SHA"])
        for path in root.iterdir():
            scan(path.name.encode(), values)
            scan(path.read_bytes(), values)
            if path.suffix == ".crate":
                with tarfile.open(path) as tar:
                    for member in tar:
                        scan(member.name.encode(), values)
                        if member.isfile():
                            scan(tar.extractfile(member).read(), values)
    if stage=="package":
        retention_proof(result.stdout)
        print(review_proof(result.stdout),file=sys.stderr)
    lines = [line for line in result.stdout.decode().splitlines() if line.startswith("PASS ")]
    if sorted(lines) != sorted("PASS "+msg for msg in table.values()):
        sys.exit("Unexpected test transcript")
    for line in lines:
        print(line)
    print("PASS", stage, "diagnostic containment")


if __name__ == "__main__":
    capture(sys.argv[1])
