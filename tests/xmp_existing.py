"""Public gateway XMP preservation with a second invocation in the same directory."""
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

import gateway_pairs as gp
import network
from edge_trials import OLD


def check_outcome(stdout, original, repeated, outcome):
    # The producer cannot grant itself credit by announcing a write or skip.
    # Check every event against the separately verified filesystem outcome.
    events = [b"DEBUG    Authenticating...", b"DEBUG    Checking session token validity",
              b"DEBUG    Checking session token validity", b"DEBUG    Session token is still valid",
              b"DEBUG    Looking up all photos and videos..."]
    if original:
        events.extend([b"DEBUG    Verified original already exists"] if repeated else
                      [b"DEBUG    Downloading original...", b"INFO     Downloaded original"])
    if outcome == "preserved":
        events.append(b"WARNING  Not overwriting XMP file")
    elif outcome == "verified":
        events.append(b"INFO     All photos and videos have been downloaded" if original else
                      b"INFO     Sidecar download completed")
    else:
        assert outcome == "refused"
    lines = stdout.splitlines(keepends=True)
    assert len(lines) == len(events)
    for line, expected in zip(lines, events, strict=True):
        assert re.fullmatch(rb"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ", line[:20])
        assert line[20:] == expected + b"\n"


def check(binary):
    cases = dict(OLD)
    for name, tag in (("spoof", b"icloudpdSpoof"), ("case", b"iCloudpd prior")):
        cases[name] = OLD["managed"].replace(b"icloudpd prior", tag)
    with network.run() as work:
        network.server.paired = gp.serve_gateway
        network.blob = gp.payload("winter")
        for flag in ("--xmp-sidecar", "--xmp-sidecar-only"):
            network.server.fixture = gp.fixture("winter", flag)
            for name in [*cases, "new", "symlink", "hardlink", "oversize", "directory"]:
                with tempfile.TemporaryDirectory(dir=work) as tmp:
                    root = Path(tmp)
                    dest = root/"out"
                    dest.mkdir(mode=0o700)
                    path = dest/"asset.JPG.xmp"
                    external = root/"outside"
                    external.write_bytes(b"untouched")
                    if name in cases:
                        path.write_bytes(cases[name])
                    elif name == "symlink":
                        path.symlink_to(external)
                    elif name == "hardlink":
                        os.link(external, path)
                    elif name == "directory":
                        path.mkdir()
                    elif name == "oversize":
                        path.write_bytes(b"T"*4096)
                    cmd = [binary, "gateway", "--allow-loopback", "--session", Path(work)/"session",
                           "-u", "alice", "--directory", "out", "--folder-structure", "none", flag]
                    for attempt in range(3 if name == "new" else 2):
                        if attempt == 2:
                            path.write_bytes(b"edited")
                        prior = path.lstat() if name != "new" or attempt else None
                        network.calls.clear()
                        p = subprocess.run(cmd, cwd=root, env=dict(PATH="/nonexistent", HOME=tmp, TZ="UTC"),
                                           input=network.probes().encode(), capture_output=True, timeout=10)
                        assert all(value.encode() not in p.stdout+p.stderr for value in
                                   (tmp, network.secret, network.second, "asset.JPG", " prior", "Spoof"))
                        assert all(token == "Bearer "+network.secret for _, token, _ in network.calls)
                        get = sum(url.startswith("/media") for url, *_ in network.calls)
                        assert get == int(not attempt and flag == "--xmp-sidecar")
                        assert external.read_bytes() == b"untouched"
                        original_requested = flag == "--xmp-sidecar"
                        assert set(dest.iterdir()) == ({path, dest/"asset.JPG"} if original_requested else {path})
                        if original_requested:
                            jpeg = dest/"asset.JPG"
                            assert not jpeg.is_symlink() and jpeg.read_bytes() == network.blob
                        if prior:
                            after = path.lstat()
                            assert (after.st_ino,after.st_mtime_ns) == (prior.st_ino,prior.st_mtime_ns)
                        if name in cases:
                            assert path.read_bytes() == cases[name] and p.returncode == 0 and not p.stderr
                            assert not path.is_symlink() and path.stat().st_nlink == 1
                            check_outcome(p.stdout, original_requested, attempt, "preserved")
                        elif name == "new" and attempt < 2:
                            assert p.returncode == 0 and not p.stderr
                            assert os.getxattr(path, "user.ferrylight.xmp") == b"1"
                            assert b'x:xmptk="ferrylight-icloud ' in path.read_bytes()
                            if not attempt:
                                original = path.read_bytes()
                            assert not path.is_symlink() and path.stat().st_nlink == 1
                            assert path.read_bytes() == original
                            check_outcome(p.stdout, original_requested, attempt, "verified")
                            continue
                        else:
                            assert p.returncode == 1 and p.stderr
                            check_outcome(p.stdout, original_requested, attempt, "refused")
                            if attempt == 2:
                                assert path.read_bytes() == b"edited"
                            if name == "oversize":
                                assert path.read_bytes() == b"T"*4096
                        assert b"completed" not in p.stdout and b"have been downloaded" not in p.stdout
                    print(flag, name, "PASS")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
