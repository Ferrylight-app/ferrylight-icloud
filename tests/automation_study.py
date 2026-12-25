"""Disposable paired observations. Never redirect non-test credentials to peers."""
import os
import json
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from http.server import ThreadingHTTPServer

import network
from option_matrix import digest,bound
from policy_pairs import MEDIA

OWNERS=("alice","bob","carol")


def picture(index):
    data=MEDIA["asset"]
    return data[:2]+b"\xff\xfe\x00\x03"+bytes([65+index])+data[2:]


def snapshot(root):
    result=[]
    for owner in OWNERS:
        for path in sorted((root/owner).rglob("*")):
            assert not path.is_symlink()
            if path.is_file():
                assert path.name in ("asset.JPG","asset.original","second.JPG","second.original","third.JPG","third.original"),path.name
                result.append([owner,path.name,digest(path.read_bytes())])
    return result


def enter(root,port):
    folder=root/".pyicloud"
    folder.mkdir(mode=0o700)
    for name in OWNERS:
        (root/name).mkdir(mode=0o700)
        (folder/name).write_text("#LWP-Cookies-2.0\nSet-Cookie3: study="+name+
                                 '; path="/"; domain=".icloud.com"; path_spec; domain_dot; secure; expires="2035-01-01 00:00:00Z"; version=0\n')
        (folder/(name+".session")).write_text(json.dumps(dict(session_token="offline",session_id=name,scnt="state")))
        f=root/(name+".json")
        f.write_text(json.dumps(dict(owner=name,origin=f"http://127.0.0.1:{port}",expires=int(time.time())+600)))
        f.chmod(0o600)


def cli(port,mail="0"):
    return [sys.executable,"-B",str(Path(__file__).with_name("option_peer.py").resolve()),str(port),str(mail)]


def isolated(root):
    return dict(PATH="/usr/bin:/bin",HOME=str(root),LC_ALL="C.UTF-8",TZ="UTC",PYTHONPATH=os.environ["PYTHONPATH"],
                PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")


def run_sync(root,peer,exe,scenario):
    pinned=exe is None
    multi=scenario.startswith("multi-")
    enter(root,peer.server_port)
    env=isolated(root) if pinned else dict(os.environ,PATH="/nonexistent")
    args=["--folder-structure","none","--no-progress-bar"]
    for owner in OWNERS if multi else OWNERS[:1]:
        args+=["-u",owner,"-d",str(root/owner)]
    result=[]
    for index in range(2 if multi else 3):
        watch=scenario!="multi-sync" and index==0
        argv=args+(["--watch-with-interval","1"] if watch else [])
        if scenario=="multi-watch" and index:
            argv=[*args[:3],"-u","bob","-d",str(root/"bob")]
        peer.sequence=[]
        peer.timing=[]
        peer.calls=[]
        peer.flag="study"
        peer.denied=multi and not index
        peer.removed=set()
        peer.multi=multi
        peer.policy={"asset":picture(0)}
        peer.conflict=peer.incomplete=False
        peer.expanded=index if not multi else 0
        peer.serial=0
        if pinned:
            cmd=cli(peer.server_port)+["--password-provider","keyring",*argv]
            data=b""
        else:
            network.mode="study"
            network.calls.clear()
            cmd=[exe,"gateway","--allow-loopback"]
            for x in argv:
                cmd.append(x)
                if Path(x).parent==root:
                    cmd+=["--session",str(root/(Path(x).name+".json"))]
            data=network.probes().encode()
        before=snapshot(root)
        identities={p:(p.stat().st_ino,p.stat().st_mtime_ns) for name in OWNERS for p in (root/name).iterdir()}
        if not pinned and multi and not index:
            invalid=[str(root/"alice") if arg==str(root/"bob") else arg for arg in cmd]
            denied=subprocess.run(invalid,cwd=root,env=env,input=data,capture_output=True,timeout=10)
            assert denied.returncode==2 and not network.calls and before==snapshot(root)
        with subprocess.Popen(cmd,cwd=root,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
            try:
                if watch:
                    p.stdin.write(data)
                    p.stdin.close()
                    p.stdin=None
                    limit=time.monotonic()+15
                    required=9 if multi else 3
                    stable={}
                    suffix=".JPG" if pinned else ".original"
                    while time.monotonic()<limit and p.poll() is None:
                        if multi and peer.denied and (root/"carol"/("asset"+suffix)).exists():
                            assert len(peer.timing)==3 and not list((root/"bob").iterdir())
                            for who in ("alice","carol"):
                                path=root/who/("asset"+suffix)
                                stable[path]=(path.stat().st_ino,path.stat().st_mtime_ns)
                            peer.denied=False
                        if len(peer.timing)>=required:
                            time.sleep(.2)
                            break
                        time.sleep(.025)
                    assert len(peer.timing)==required,(scenario,peer.sequence)
                    assert p.poll() is None,"early watch exit"
                    if multi:
                        assert len(stable)==2 and (root/"bob"/("asset"+suffix)).read_bytes()==picture(1)
                        identities.update(stable)
                    p.send_signal(signal.SIGINT)
                    data=None
                out,err=p.communicate(data,timeout=20)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
        assert all(k.encode() not in out+err for k in (network.secret,network.second,network.third))
        assert all((p.stat().st_ino,p.stat().st_mtime_ns)==v for p,v in identities.items())
        row=dict(id=secrets.token_hex(16),
                 status=p.returncode,out=digest(out),err=digest(err),server=peer.sequence.copy(),
                 before=before,after=snapshot(root),intervals=[(b-a)//1000000 for a,b in zip(peer.timing,peer.timing[1:])])
        if os.getenv("DEBUG_OPTION"):
            print(scenario,index,row["status"],row["server"],row["intervals"],[r[:2] for r in row["after"]],len(out),len(err),flush=True)
        row["signal"]=int(signal.SIGINT) if watch else None
        if pinned:
            row["passes"]=out.count(b"have been downloaded")
            row["interrupted"]=b"KeyboardInterrupt" in err
        row["argv"]=[str(x) if Path(x).parent!=root else Path(x).name for x in cmd[(5 if pinned else 1):]]
        result.append(row)
    return result


def fingerprint(name,run,attempt):
    dataset=[name,run,attempt,[digest(picture(i)) for i in range(5)],
             [digest(Path(__file__).with_name(k).read_bytes()) for k in ("automation_study.py","automation_auth.py","option_peer.py",
                    "option_reference.py","option_matrix.py","policy_pairs.py","network.py","local_notices.py","direct.py")]]
    return digest(json.dumps(dataset,separators=(",",":")).encode())


def report(result,binary):
    mail=result.pop("public-mail",None)
    data=bound(result,binary)
    if mail is not None:data["smtp"]=mail
    for name,rows in result.items():
        src=fingerprint(name,data["run"],data["attempt"])
        for i,row in enumerate(rows):
            row["source"]=src
            row["seal"]=digest(json.dumps([data["revision"],binary,i,row],separators=(",",":"),sort_keys=True).encode())
    return data


def sync(exe=None):
    from option_reference import Peer
    from contextlib import ExitStack
    with ExitStack() as stack:
        if exe is None:
            peer=stack.enter_context(ThreadingHTTPServer(("127.0.0.1",0),Peer))
            threading.Thread(target=peer.serve_forever,daemon=True).start()
            stack.callback(peer.shutdown)
        else:
            stack.enter_context(network.run())
            peer=network.server
        result={}
        for scenario in ("multi-sync","multi-watch","watch-sync"):
            with tempfile.TemporaryDirectory() as work:
                result[scenario]=run_sync(Path(work),peer,exe,scenario)
        return result


if __name__=="__main__":
    signal.signal(signal.SIGINT,signal.default_int_handler)
    exe=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None
    result=sync(exe)
    if not exe:
        from automation_auth import reference,mail_reference
        result.update(reference(("providers","web-login")))
        result["public-mail"]=[]
        result["notification-retry"]=mail_reference(result["public-mail"])
    Path(sys.argv[1]).write_text(json.dumps(report(result,digest(exe.read_bytes()) if exe else os.environ["OPTION_SOURCE"])))
