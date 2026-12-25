"""Isolated subprocesses. No shared mutable transport, clock, profile or output root."""
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
import json, os, secrets, select, signal, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
from gateway_pairs import Upstream, serve_gateway, digest, fingerprint, fixture, network, payload
import stream_capture

INDEX={"immediate":1,"second":2,"last":15,"running":None,"cancel":None,"invalid":None,"invalid-cancel":None,"recovered":2}
OLD={"empty":b"", "broken":b"<unfinished", "user":b"<user/>"}
for tag,author in (("foreign","ferrylight-icloud"),("managed","icloudpd")):
    OLD[tag]=f'<x:xml_doc xmlns:x="adobe:ns:meta/" x:xmptk="{author} prior"/>'.encode()


def setup(name,side):
    index=name in INDEX
    argv=["-u","alice","--directory","out","--folder-structure","none"]
    argv+=(["--ignore-indexing-state"]*side if index else ["--xmp-sidecar-only" if side else "--xmp-sidecar"])
    data=fixture("ok" if index else "winter",None)
    before={} if index else {"asset.JPG.xmp":digest(OLD[name])}
    return argv,data,before,fingerprint([name,argv,data,before,INDEX.get(name)])


class Gateway(network.Handler):
    def do_GET(self):
        assert self.headers["Authorization"]=="Bearer "+network.secret
        self.server.calls.append([self.path.partition("?")[0],self.headers.get("Range")])
        if self.path.startswith("/media?"):
            return self.send(200,self.server.payload,Content_Length=str(len(self.server.payload)))
        if self.path=="/libraries":
            self.server.fixture["indexed"]=self.server.state()
        return serve_gateway(self)


def trial(launcher,name,side):
    argv,data,before,source=setup(name,side)
    ident=secrets.token_hex(16)
    times=[]
    def state():
        times.append(time.monotonic_ns())
        return None if name in ("invalid","invalid-cancel") or name=="recovered" and len(times)==1 else (name not in INDEX or INDEX[name]==len(times))
    with tempfile.TemporaryDirectory() as work, socket.socket() as sink, ThreadingHTTPServer(("127.0.0.1",0),Gateway if launcher else Upstream) as s:
        sink.bind(("127.0.0.1",0))
        sink.listen()
        root=Path(work)
        path=root/"out"
        path.mkdir(mode=0o700)
        if before:(path/"asset.JPG.xmp").write_bytes(OLD[name])
        s.fixture,s.payload,s.calls,s.state=data,payload("ok" if name in INDEX else "winter"),[],state
        env=dict(PATH="/usr/bin:/bin",TZ="UTC",LC_ALL="C.UTF-8",HOME=work,PYTHONDONTWRITEBYTECODE="1")
        if launcher:
            session=root/"session"
            session.write_text(json.dumps(dict(owner="alice",origin=f"http://127.0.0.1:{s.server_port}",expires=int(time.time())+600)))
            session.chmod(0o600)
            cmd=[launcher,"gateway","--allow-loopback","--session",session]
            stdin=json.dumps([["alice",f"http://127.0.0.1:{s.server_port}",network.secret]]).encode()
        else:
            (root/".pyicloud").mkdir(mode=0o700)
            (root/".pyicloud/alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
            env.update(PYTHONPATH=os.environ["PYTHONPATH"],PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")
            cmd=[sys.executable,"-B",Path(__file__).with_name("option_peer.py").resolve(),str(s.server_port),str(sink.getsockname()[1])]
            stdin=b""
        thread=threading.Thread(target=s.serve_forever,args=(.05,),daemon=True)
        thread.start()
        sent=0
        start=time.monotonic_ns()
        try:
            with subprocess.Popen(cmd+argv,cwd=root,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                try:
                    if name in ("cancel","invalid-cancel"):
                        p.stdin.write(stdin)
                        p.stdin.close()
                        p.stdin=None
                        while not times and (time.monotonic_ns()-start)<15_000_000_000:
                            assert p.poll() is None
                            time.sleep(.02)
                        assert times
                        time.sleep(.35)
                        sent=(time.monotonic_ns()-times[0])//1000000
                        p.send_signal(signal.SIGINT)
                        out,err=p.communicate(timeout=6)
                    else:
                        out,err=p.communicate(stdin,timeout=100)
                finally:
                    if p.poll() is None:p.kill()
                elapsed=(time.monotonic_ns()-start)//1000000
        finally:
            s.shutdown()
            thread.join()
        assert all(v.encode() not in out+err for v in (network.secret,network.second)), "private observation"
        assert not select.select([sink],[],[],0)[0] and set(f.name for f in root.iterdir())<=({"out","session"} if launcher else {"out",".pyicloud"})
        # Observe both sides identically. The mandatory xmp_existing.py run
        # checks product preservation and diagnostics on separate fixtures.
        assert path.is_dir() and not path.is_symlink()
        files={}
        for f in path.iterdir():
            assert not f.is_symlink() and f.is_file() and f.stat().st_nlink==1
            content=f.read_bytes()
            assert all(v.encode() not in content+os.fsencode(f.name) for v in (network.secret,network.second)), "private observation"
            files[f.name]=digest(content)
        if launcher and name in INDEX:
            assert not err
            null = name in ("invalid","invalid-cancel","recovered")
            blocked = null or (not side and name != "immediate")
            state_label = b"None" if null else b"RUNNING"
            expected = b"DEBUG    Library indexing state is "+state_label+b" (attempt 1/15), retrying in 4s"
            assert [line[20:] for line in out.splitlines() if b"Library indexing state is" in line] == ([expected] if blocked else [])
            failure = b"ERROR    Library indexing state unavailable after 15 checks"
            assert out.count(failure) == int(name == "invalid")
            if name in ("invalid","cancel","invalid-cancel") or (name=="running" and not side):
                assert not files and b"Downloading" not in out and b"downloaded" not in out
                assert not any(url != "/libraries" for url,_ in s.calls)
                assert p.returncode == (-signal.SIGINT if name.endswith("cancel") else 1)
        intervals=[(b-a)//1000000 for a,b in zip(times,times[1:])]
        stream_capture.record("edge",[ident,name,side,source],p.returncode,out,err)
        row=dict(id=ident,source=source,argv=argv,before=before,files=files,status=p.returncode,signal=max(0,-p.returncode),
                 out=digest(out),err=digest(err),server=s.calls,elapsed=elapsed,intervals=intervals,sent=sent)
        stream_capture.observation("edge",name,side,row)
        return row


def collect(launcher):
    names=[*INDEX,*OLD]
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures={(name,i):pool.submit(trial,launcher,name,i) for name in names for i in range(2)}
        return {name:[futures[name,i].result() for i in range(2)] for name in names}
