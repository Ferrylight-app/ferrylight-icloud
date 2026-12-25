"""Cancellation inside HTTP is a negative control, never a completed watch trial."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from unittest.mock import patch

sys.path.append(str(Path("tests").resolve()))
import network
from option_matrix import args, digest, files, prepare, watch_boundary
from option_effects import clock_rows
from delivery import gateway_log


def interrupt(binary):
    waiting, released = threading.Event(), threading.Event()
    send = network.Handler.send

    def delayed(handler, *values, **kwargs):
        cycles = sum(path=="/libraries" for path,_,_ in network.calls)
        if cycles==5 and handler.path.startswith("/pages?") and not waiting.is_set():
            waiting.set()
            time.sleep(2)
            released.set()
            return
        return send(handler,*values,**kwargs)

    def snapshot(root):
        expected = [["out/"+name+".JPG",digest(network.JPEG)] for name in ("asset","second")]
        assert files(root)==expected
        paths = sorted((root/"out").iterdir())
        assert [p.name for p in paths]==["asset.JPG","second.JPG"]
        return [(p.stat().st_ino,p.stat().st_mtime_ns) for p in paths]

    with patch.object(network.Handler,"send",delayed), network.run() as work:
        root = Path(work)
        network.mode = "matrix"
        network.blob = network.JPEG
        network.server.counter = None
        network.calls.clear()
        name = "watch-with-interval"
        prepare(root,name)
        cmd = [binary,"gateway","--allow-loopback","--session",root/"session",*args(name,1)]
        with subprocess.Popen(cmd,cwd=root,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              env=dict(os.environ,PATH="/nonexistent")) as child:
            try:
                child.stdin.write(network.probes().encode())
                child.stdin.close()
                child.stdin = None
                assert waiting.wait(15)
                before = snapshot(root)
                assert not released.is_set() and child.poll() is None
                child.send_signal(signal.SIGINT)
                out,err = child.communicate(timeout=6)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate()
        assert released.wait(3)
        assert child.returncode==-signal.SIGINT and not err
        assert all(value.encode() not in out for value in (network.secret,network.second,str(root)))
        assert before==snapshot(root)
        assert all(auth=="Bearer "+network.secret for _,auth,_ in network.calls)
        paths = [path.partition("?")[0]+("/end" if path.endswith("&cursor=second") else "")
                 for path,_,_ in network.calls]
        page = ["/libraries","/pages","/pages/end"]
        assert paths==page+["/media"]*2+page*3+page[:2]
        stamps = clock_rows(out)
        assert len(stamps)==39 and not watch_boundary(out,False)
        complete = gateway_log(stamps[:34],cycles=4,originals=2).encode()
        assert out.startswith(complete)
        pending = ["DEBUG    Authenticating...","DEBUG    Checking session token validity",
                   "DEBUG    Checking session token validity","DEBUG    Session token is still valid",
                   "DEBUG    Looking up all photos and videos..."]
        assert out[len(complete):]==b"".join((t+" "+msg+"\n").encode() for t,msg in zip(stamps[34:],pending,strict=True))
        try:
            gateway_log(stamps,cycles=5,originals=2)
        except ValueError:
            return
        raise AssertionError("partial fifth pass accepted")


if __name__=="__main__":
    interrupt(Path(sys.argv[1]).resolve())
    print("Interrupted HTTP watch rejected as incomplete, both originals intact")
