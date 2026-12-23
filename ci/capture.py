"""Contain both diagnostic streams and emit only a checked, fixed transcript."""
import base64
import os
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


def capture(stage):
    table = {"reference":REFERENCE, "package":PACKAGE}[stage]
    markers = {key:secrets.token_hex(16) for key in ("FL_FIRST", "FL_SECOND", "FL_VAULT")}
    values = [v.encode() for v in markers.values()]
    result = subprocess.run(["bash", f"ci/{stage}.sh"], env={**os.environ, **markers}, capture_output=True)
    scan(result.stdout, values)
    scan(result.stderr, values)
    if result.returncode:
        # Never pass arbitrary diagnostics or command escapes through to the runner.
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
