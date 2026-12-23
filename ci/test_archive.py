"""Destructive checks on a private copy of this run's actual package."""
from pathlib import Path
import shutil
import sys
import tempfile

import gate


def reject(root, sha):
    try:
        gate.archive(root, sha)
    except ValueError:
        return
    raise RuntimeError("archive substitution accepted")


def test(source, sha):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        name = gate.CRATE + ".crate"
        for path in ("COMMIT", "SHA256SUMS", name):
            shutil.copyfile(source/path, root/path)
        gate.archive(root, sha)
        original = (root/name).read_bytes()
        (root/name).write_bytes(original + b"bad")
        reject(root, sha)
        (root/name).write_bytes(original)
        (root/"SHA256SUMS").write_bytes(b"")
        reject(root, sha)
        other = ("0" if sha[0] != "0" else "1")+sha[1:]
        (root/"COMMIT").write_text(other+"\n")
        (root/"SHA256SUMS").write_text("".join(
            f"{gate.digest((root/p).read_bytes())}  {p}\n" for p in ("COMMIT", name)))
        reject(root, other)


if __name__ == "__main__":
    test(Path(sys.argv[1]), sys.argv[2])
