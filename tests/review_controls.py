"""Installed CLI controls, confined to the synthetic Secret Service and loopback peer."""
import contextlib
import ctypes
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import pty
import subprocess
import sys
import tempfile
from unittest.mock import patch

import review_backup as rb
from policy_direct import Approvals, Library


ATTR = "user.ferrylight.review"


def inject(call, binary, *args):
    # Restrict only this child and its exec. Never use preexec_fn in the threaded peer.
    assert call in ("fsync", "fgetxattr", "fsetxattr")
    assert Path(binary).name == "ferrylight-download"
    sec = ctypes.CDLL("libseccomp.so.2")
    sec.seccomp_init.restype = ctypes.c_void_p
    ctx = ctypes.c_void_p(sec.seccomp_init(0x7fff0000))
    nr = sec.seccomp_syscall_resolve_name(call.encode())
    code = errno.EIO if call == "fsync" else errno.ENOTSUP
    if not ctx or nr < 0 or sec.seccomp_rule_add(ctx, 0x50000 | code, nr, 0) or sec.seccomp_load(ctx):
        raise RuntimeError("fault injection unavailable")
    os.execv(binary, [binary, *args])


def require_peer(server):
    assert os.environ["FERRYLIGHT_TEST_VAULT"] == "disposable"
    assert server.server_address[0] == "127.0.0.1"


def legacy(ca, server, profile, lib, folder, *, compare=False):
    """Produce the old pending row after a genuine unacknowledged modify."""
    require_peer(server)
    scope = hashlib.sha256(ca.read_bytes()).hexdigest() + "-" + str(server.server_port)
    keys = ["application","ferrylight-direct","scope",scope,"profile",profile]

    def read():
        return json.loads(subprocess.run(["secret-tool","lookup",*keys], capture_output=True,
                                         check=True, timeout=10).stdout)

    def digest(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",",":")).encode()).hexdigest()

    state = read()
    library = digest([state["binding"],state["owner"],"p99-ckdatabasews.icloud.com",lib.zone])
    subject = [*lib.ids["asset"],"asset.JPG",lib.tags["asset"]]
    pending = {digest([library,*rb.identity(folder)]): subject}
    if compare:
        assert state["backupReview"] == pending
        assert "backupAttempts" not in state and "backupDirectories" not in state
        return
    row, = state.pop("backupAttempts").values()
    assert row[:5] == [*subject,library] and row[6] in state["attemptedDownloads"].values()
    assert state.pop("backupDirectories") and not state.get("backupReview")
    state["backupReview"] = pending
    subprocess.run(["secret-tool","store","--label=synthetic review",*keys],
                   input=json.dumps(state).encode(), capture_output=True, check=True, timeout=10)
    assert read() == state


def miss(root):
    with tempfile.TemporaryDirectory(dir=root) as work:
        folder = Path(work)/"old"
        folder.mkdir(mode=0o700)
        for key,data in rb.MEDIA.items():
            (folder/(key+".JPG")).write_bytes(data)
        marker = os.urandom(32)
        os.setxattr(folder, ATTR, marker)
        with patch.object(rb,"identity",side_effect=[(7,11)]+[(7,12)]*512) as calls:
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    rb.reallocate(folder,Path(work),ATTR,marker)
            except AssertionError as error:
                assert str(error) == "no physical inode reuse evidence" and calls.call_count == 513
                assert out.getvalue() == "inode miss: no match in 512 allocations\n"
            else:
                raise AssertionError("incorrectly credited allocation miss")


def check(exe, ca, server, profile, root, start, trace, confidential, owner):
    require_peer(server)
    miss(root)
    server.approvals = Approvals()
    binary = exe.with_name("ferrylight-download")
    for test in ("fsync","fgetxattr","fsetxattr","short","unknown"):
        lib = server.pair = Library("partial",owner)
        folder = root/("review-"+test)
        folder.mkdir(mode=0o700)
        cmd = [binary,"direct","--local-ca",str(ca),"--port",str(server.server_port),"-u",profile,
               "-d",str(folder),"--folder-structure","none","--delete-after-download","--confirm-write","-"]
        if test in ("short","unknown"):
            os.setxattr(folder,ATTR,os.urandom(3 if test=="short" else 32))
        for key in rb.MEDIA:
            (folder/(key+".JPG")).write_bytes(b"foreign")
        original = os.getxattr(folder,ATTR) if ATTR in os.listxattr(folder) else None
        for first in (True,False):
            start("policy-pair")
            prefix = [sys.executable,__file__,test] if first and original is None else []
            master,slave = pty.openpty()
            try:
                result = subprocess.run([*prefix,*cmd],cwd=folder,stdin=slave,stderr=slave,stdout=subprocess.PIPE,
                                        env=dict(os.environ,PATH="/nonexistent"),timeout=30)
                os.set_blocking(master,False)
                with contextlib.suppress(BlockingIOError):
                    assert not os.read(master,512)
            finally:
                os.close(master)
                os.close(slave)
            confidential(result.stdout)
            stage = json.loads(result.stdout)["stage"]
            assert not lib.writes and not lib.attempts and all(x[1]!="modify" for x in trace())
            assert all((folder/(k+".JPG")).read_bytes()==b"foreign" for k in rb.MEDIA)
            current = os.getxattr(folder,ATTR) if ATTR in os.listxattr(folder) else None
            if first:
                assert (result.returncode,stage)==(1,"directory")
                if test=="fsync":
                    assert original is None and len(current)==32
                else:
                    assert original==current
                marker = current
            elif marker is not None:
                assert (result.returncode,stage)==(1,"directory") and current==marker
            else:
                assert (result.returncode,stage)==(0,"skipped")
            print("review control",test,result.returncode,stage,flush=True)


if __name__=="__main__":
    inject(*sys.argv[1:])
