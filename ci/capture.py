"""Contain both diagnostic streams and emit only a checked, fixed transcript."""
import base64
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
    known = ("direct", "delivery", "installed", "mobile_contract", "network",
             "batch", "mirror", "unsupported", "cloud", "vault_pair", "option_runs", "option_fresh", "option_installed", "policy_pairs", "policy_direct", "stop_matrix", "adp_observer", "option_reference", "automation_study", "automation_auth", "sdk", "mcp")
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
    return "package line " + step + ", frames " + " ".join(f"{name}:{line}" for name,line in sites[-5:])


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


def capture(stage):
    table = {"reference":REFERENCE, "package":PACKAGE}[stage]
    markers = {key:secrets.token_hex(16) for key in ("FL_FIRST", "FL_SECOND", "FL_VAULT")}
    values = [v.encode() for v in markers.values()]
    result = subprocess.run(["bash", f"ci/{stage}.sh"], env={**os.environ, **markers}, capture_output=True)
    scan(result.stdout, values)
    scan(result.stderr, values)
    if result.returncode:
        # Never pass arbitrary diagnostics or command escapes through to the runner.
        if stage == "package":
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
    lines = [line for line in result.stdout.decode().splitlines() if line.startswith("PASS ")]
    if sorted(lines) != sorted("PASS "+msg for msg in table.values()):
        sys.exit("Unexpected test transcript")
    for line in lines:
        print(line)
    print("PASS", stage, "diagnostic containment")


if __name__ == "__main__":
    capture(sys.argv[1])
