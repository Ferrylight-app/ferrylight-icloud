"""Race two installed Direct clients against a disposable, versioned HTTPS peer."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import threading

from policy_direct import Approvals, Library
from policy_pairs import MEDIA, listing, flags, digest

CASES = ("profiles", "moved", "owners", "single", "single-independent")


def installed(exe):
    assert __debug__ and os.environ["FERRYLIGHT_TEST_VAULT"] == "disposable"
    assert exe.is_absolute() and exe.name == "ferrylight-cloud"
    archive = hashlib.sha256(Path(os.environ["FL_ARCHIVE"]).read_bytes()).hexdigest()
    for role in ("cloud", "download", "fetch"):
        tool = exe.with_name("ferrylight-" + role)
        assert tool.is_file() and not tool.is_symlink()
        check = sp.run([tool, "--package-id"], capture_output=True, timeout=5, check=True)
        assert not check.stderr and check.stdout == f"fl-role-v1-{tool.name} fl-package-v1-{archive}\n".encode()


def check(scenario, exe, ca, server, profile, root, session, second_login, begin, confidential, errors):
    assert scenario in CASES and server.server_address[0] == "127.0.0.1"
    assert os.environ["FERRYLIGHT_TEST_VAULT"] == "disposable"
    server.approvals = Approvals()
    ep = ["direct", "--local-ca", str(ca), "--port", str(server.server_port)]
    binary = exe.with_name("ferrylight-download")
    env = dict(os.environ, PATH="/nonexistent")
    single = scenario in ("single", "single-independent")
    owners = scenario == "owners"
    moved = scenario == "moved"
    second, other = (profile, session) if single else second_login(owners, moved)
    assert (profile == second) == single
    assert (session[0] != other[0]) == owners
    assert (session[1] == other[1]) == (session[2] == other[2]) == single
    assert (session[3] != other[3]) == moved
    sessions = (session, other)
    original = Library("delete-list", session[0])
    separate = original
    if owners:
        separate = Library("delete-list", other[0])
        separate.ids = original.ids.copy()
        separate.tags = original.tags.copy()
    libs = (original, separate)
    initial = original.tags["asset"]
    first = threading.Event()
    release = threading.Event()
    contender = threading.Event()
    settled = threading.Event()
    lock = threading.Lock()
    requests = []
    replies = []

    class Router:
        def route(self, peer, host, path, data, entry, setup, cdn, photos):
            # Each cookie and signed media URL belongs to exactly one test login.
            for index, (owner, cookie, flow, cloud) in enumerate(sessions):
                if host == cdn:
                    assert not peer.headers.get("Cookie") and not peer.headers.get("Authorization")
                    if peer.path == path + "?sig=" + flow:
                        assert peer.command == "GET"
                        return peer.send(200, libs[index].media[path[1:]])
                elif peer.headers.get("Cookie") == "X-APPLE-WEBAUTH-TOKEN=" + cookie:
                    assert peer.command == "POST"
                    if host == setup:
                        assert path.endswith("/validate")
                        return peer.send(200, dict(
                            dsInfo=dict(dsid=owner, hsaVersion=2), hsaTrustedBrowser=True,
                            hsaChallengeRequired=False, isADPEnabled=False,
                            webservices=dict(photosupload=dict(url="https://" + photos),
                                             ckdatabasews=dict(url="https://" + cloud))))
                    assert host == cloud and peer.path == path + "?dsid=" + owner
                    return self.cloud(index, peer, path, data, entry, "policy-pair", cdn, flow)
            raise AssertionError("unbound test request")

        def cloud(self, index, peer, path, data, *rest):
            lib = libs[index]
            if not path.endswith("/modify"):
                return lib.cloud(peer, path, data, *rest)
            op, = data["operations"]
            rec = op["record"]
            assert data["atomic"] and op["operationType"] == "update" and rec["recordType"] == "CPLAsset"
            assert rec["fields"] == {"isDeleted": {"value": 1}} and rec["recordName"] == lib.ids["asset"][0]
            assert data["zoneID"] == lib.zone and rec["recordChangeTag"] == initial
            with lock:
                requests.append((index, path, data, lib.ids["asset"]))
                n = len(requests)
            if n == 1:
                first.set()
                assert release.wait(20)
            elif n == 2:
                contender.set()
                assert settled.wait(20)
            else:
                raise AssertionError("unexpected additional modify")
            with lock:
                if lib.tags["asset"] != rec["recordChangeTag"]:
                    assert lib.trash == {"asset"}
                    replies.append(409)
                    return peer.send(409, dict(serverErrorCode="TRY_AGAIN_LATER", reason="retry"))
                ret = lib.cloud(peer, path, data, *rest)
                assert lib.tags["asset"] != initial and lib.trash == {"asset"}
                replies.append(200)
                settled.set()
                return ret

    server.pair = Router()
    begin()
    dirs = [root/"A", root/"B"]
    cmds = []

    def invoke(cmd, folder):
        p = sp.run(cmd, cwd=folder, env=env, stdin=sp.DEVNULL, capture_output=True, timeout=25)
        confidential(p.stdout + p.stderr)
        assert not p.stderr and not errors
        return p.returncode, json.loads(p.stdout)

    def snapshot():
        result = []
        for folder in dirs:
            assert not folder.is_symlink()
            files = {}
            for path in folder.iterdir():
                info = path.lstat()
                assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                files[path.name] = (info.st_dev, info.st_ino, info.st_mode, path.read_bytes())
            result.append(files)
        return result

    for i, (folder, account, lib) in enumerate(zip(dirs, (profile, second), libs, strict=True)):
        folder.mkdir(mode=0o700)
        target = i if scenario == "single-independent" else 0
        for key, raw in MEDIA.items():
            if scenario == "single-independent" and key != list(MEDIA)[target]:
                continue
            rc, _ = invoke([exe, *ep, account, "download", "PrimarySync", lib.ids[key][1],
                            key + ".JPG", digest(raw)], folder)
            assert rc == 0 and (folder/(key + ".JPG")).read_bytes() == raw
        (folder/"list").write_text(listing("delete-list").splitlines()[target] + "\n")
        cmd = [binary, *ep, "-u", account, "-d", str(folder), *flags("delete-list")]
        rc, result = invoke([*cmd, "--dry-run"], folder)
        assert rc == 0 and result["stage"] == "planned"
        cmds.append([*cmd, "--confirm-write", result["confirmation"]])
    assert cmds[0][-1] != cmds[1][-1]
    before = snapshot()
    for i, files in enumerate(before):
        expected = [list(MEDIA)[i]] if scenario == "single-independent" else list(MEDIA)
        assert set(files) == {"list", *(key + ".JPG" for key in expected)}
        assert all(files[key + ".JPG"][-1] == MEDIA[key] for key in expected)
    for i in range(2):
        rc, result = invoke([*cmds[i][:-1], cmds[1-i][-1]], dirs[i])
        reason = "local-copy" if scenario == "single" and i == 0 else "approval"
        assert rc == 1 and result["stage"] == reason and not requests and snapshot() == before
    if scenario == "single":
        # Only the more recent download has the current local receipt.
        rc, result = invoke(cmds[0], dirs[0])
        assert rc == 1 and result["stage"] == "local-copy" and not requests
        cmds.reverse()
        dirs.reverse()
        before.reverse()
    if scenario == "single-independent":
        for i in range(2):
            rc, result = invoke([*cmds[i][:-2], "--dry-run"], dirs[i])
            assert rc == 0 and result["confirmation"] == cmds[i][-1]

    def launch(i):
        return sp.Popen(cmds[i], cwd=dirs[i], env=env, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE)

    def finish(p):
        out, err = p.communicate(timeout=25)
        confidential(out + err)
        assert not err
        result = json.loads(out)
        return p.returncode, result["stage"]

    a = launch(0)
    b = None
    try:
        assert first.wait(15), "first command did not reach modify"
        b = launch(1)

        def watch():
            try:
                b.wait(timeout=30)
            except sp.TimeoutExpired:
                return
            contender.set()

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        # Open only on an observed request or process exit. Timeouts fail.
        assert contender.wait(15), "contender timeout"
        with lock:
            count = len(requests)
            assert not replies and not any(lib.writes for lib in libs)
        release.set()
        left, right = finish(a), finish(b)
        watcher.join(3)
        assert not watcher.is_alive()
    finally:
        release.set()
        for child in (a, b):
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=3)
    assert not errors and snapshot() == before
    writes = sum(len(lib.writes) for lib in set(libs))
    # Report counts before asserting them, including on an unguarded build.
    print("retention-race", scenario, "before", count, "total", len(requests),
          "applied", writes, "http", ",".join(map(str, replies)), flush=True)
    assert left == (0, "retained") and requests[0][0] == 0 and count == len(requests)
    if count == 2:
        assert requests[1][0] == 1 and requests[0][1:] == requests[1][1:]
    if owners:
        assert count == writes == 2 and replies == [200, 200] and right == (0, "retained")
    else:
        assert count == writes == 1 and replies == [200]
        assert right == (1, "inventory" if single else "write-busy")


if __name__ == "__main__":
    installed(Path(sys.argv[1]))
    for scenario in CASES:
        sp.run([sys.executable, "-B", str(Path(__file__).with_name("direct.py")), sys.argv[1],
                "--retention-race", scenario], check=True, timeout=150)
    print("PASS installed Direct retention contention and owner isolation")
