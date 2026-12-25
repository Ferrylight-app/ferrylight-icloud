"""Refuse ambiguous local cleanup and unauthorized gateway policies."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import network
from option_matrix import args, prepare


def invoke(command, session, root, flags):
    network.calls.clear()
    result = subprocess.run([*command, "gateway", "--allow-loopback", "--session", str(session), *flags],
                            cwd=root, input=network.probes().encode(), capture_output=True, timeout=10)
    if "--delete-list" in flags or "--keep-icloud-recent-days" in flags:
        assert not network.calls
    assert all(value.encode() not in result.stdout + result.stderr for value in (str(root), network.secret, network.second))
    return result


def refusal(command):
    with network.run() as work, tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        prepare(root, "delete-list")
        items = root/"list"
        for name, side, status in (("delete-list", 1, 1), ("delete-list-allow-undated", 1, 1),
                                   ("keep-icloud-recent-days", 1, 1)):
            p = invoke(command, Path(work)/"session", root, args(name, side))
            assert (p.returncode, p.stdout, p.stderr) == (status, b"", b"Denied\n")
        flags = args("delete-list", 1)
        items.write_bytes(b"private-name\t4\n")
        p = invoke(command, Path(work)/"session", root, flags)
        assert p.returncode == 2 and b"no DATE" in p.stdout and b"private-name" not in p.stdout and not p.stderr
        items.write_bytes(b"one\t4\t1700000000\ntwo\t4\t1700000001\n")
        p = invoke(command, Path(work)/"session", root, [*flags, "--delete-list-max", "1"])
        assert (p.returncode, p.stdout, p.stderr) == (2, b"Delete list has 2 entries, more than --delete-list-max 1\n", b"")
        for payload in (b"", b"private-name\t1\tNaN", b"x"*65537, b"\xff"):
            items.write_bytes(payload)
            p = invoke(command, Path(work)/"session", root, flags)
            assert (p.returncode, p.stdout, p.stderr) == (2, b"", b"Invalid arguments\n")
        items.write_bytes(b"private-name\t4\t1700000000\n")
        foreign = root/"other"
        items.rename(foreign)
        for link in (os.symlink, os.link):
            link(foreign, items)
            p = invoke(command, Path(work)/"session", root, flags)
            assert (p.returncode, p.stdout, p.stderr) == (2, b"", b"Invalid arguments\n")
            items.unlink()
        assert foreign.read_bytes() == b"private-name\t4\t1700000000\n"


def gallery(command):
    with network.run() as work:
        network.mode = "matrix"
        network.server.counter = None
        network.blob = network.JPEG
        for name in ("auto-delete", "prune-orphans", "prune-orphans-adopt-existing"):
            network.server.matrix_shared = name.startswith("prune")
            lock = ".icloudpd-" + ("prune" if network.server.matrix_shared else "autodelete") + ".lock"
            with tempfile.TemporaryDirectory(dir=work) as temp:
                root = Path(temp)
                prepare(root, name)
                out = root/"out"
                held = out/lock
                foreign = root/"other"
                foreign.write_bytes(b"keep")
                def run(ok=False):
                    p = invoke(command, Path(work)/"session", root, args(name, 1))
                    assert p.returncode == (0 if ok else 1)
                    assert all(path.split("?")[0] in ("/libraries", "/pages", "/media") for path, _, _ in network.calls)
                    assert (out/"unmanaged").read_bytes() == foreign.read_bytes() == b"keep"
                    assert (out/"asset.JPG").read_bytes() == network.JPEG
                    if not ok:
                        assert b"All photos" not in p.stdout and not (out/"second.JPG").exists()
                        assert not any(path.startswith("/media") for path, _, _ in network.calls)
                held.symlink_to(foreign)
                run()
                held.unlink()
                with held.open("xb") as handle:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    run()
                for bad in ("extra.jpg", "asset.JPG.xmp", "ASSET.jpg", "second.JPG"):
                    path = out/bad
                    path.write_bytes(b"keep")
                    if bad == "second.JPG":
                        p = invoke(command, Path(work)/"session", root, args(name, 1))
                        assert p.returncode == 1 and not any(x.startswith("/media") for x, _, _ in network.calls)
                    else:
                        run()
                    assert path.read_bytes() == b"keep"
                    path.unlink()
                for link in (os.symlink, os.link):
                    link(foreign, out/"unknown")
                    run()
                    (out/"unknown").unlink()
                for downloads in (1, 0):
                    run(True)
                    assert sum(x.startswith("/media") for x, _, _ in network.calls) == downloads
                    assert sum(x.startswith("/pages") for x, _, _ in network.calls) == 4
                    assert (out/"second.JPG").read_bytes() == network.JPEG and held.read_bytes() == b""


if __name__ == "__main__":
    binary = [Path(sys.argv[1]).resolve(strict=True)]
    refusal(binary)
    gallery(binary)
