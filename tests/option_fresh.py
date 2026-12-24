"""One real process and isolated account state per treatment, loopback peers only."""
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading

from automation_auth import Login, browser, cli, isolated, observe, sample
from local_notices import sink
from option_matrix import digest

AUTH=("username","password","password-provider","mfa-provider","webui-api","webui-host")
MAIL=("smtp-host","smtp-port","smtp-username","smtp-password","notification-email")


PASSWORD=("omitted","raw-option","shared-secret","literal-dash","wrong-secret")


def treatment(name,side):
    args=["--auth-only","--no-progress-bar"]
    if name!="username" or side:
        args+=["--username","owner"]
    host="127.0.0.2" if side and name in ("webui-host","smtp-host") else "127.0.0.1"
    if name in MAIL:
        return args+["--smtp-host",host,"--smtp-port","alternate" if side and name=="smtp-port" else "primary",
                     "--notification-email","alternate@example.invalid" if side and name=="notification-email" else "target@example.invalid",
                     "--notification-email-from","source@example.invalid",
                     "--smtp-username","other@example.invalid" if name=="smtp-username" and not side else "user@example.invalid",
                     "--smtp-password","-"]
    if name=="password":
        return args+["--password-provider","parameter","--cookie-directory","private"]+["--password","-"]*bool(side)+["--mfa-provider","console"]*(side>=2)
    if name in ("username","password-provider"):
        return args+["--password-provider","keyring"]+["--password-provider","console"]*(name=="username" or side)
    return (args+["--webui-host",host,"--password-provider","webui"]+
            ["--mfa-provider","webui"]*(name!="mfa-provider" or side)+["--webui-api"]*(name=="webui-api" and side))


def input_digest(name,side):
    args=treatment(name,side)
    scope=[args,PASSWORD[side] if name=="password" else None,"expired" if name in MAIL else "new","invalid" if name=="smtp-password" and not side else "standard",
           digest(Path(__file__).read_bytes())]
    return digest(json.dumps(scope).encode())


def binding(report,name,side,row):
    origin=[report[k] for k in ("revision","run","attempt","program")]
    return digest(json.dumps([origin,name,side,{k:v for k,v in row.items() if k!="binding"}],sort_keys=True).encode())


def collect(report,ca,key,installed=None):
    pinned=installed is None
    if not pinned:
        binary,port,start,trace,confidential=installed
    results={}
    with ExitStack() as stack:
        if pinned:
            peer=stack.enter_context(ThreadingHTTPServer(("127.0.0.1",0),Login))
            threading.Thread(target=peer.serve_forever,daemon=True).start()
            stack.callback(peer.shutdown)
        matrix="pinned" if pinned else "installed"
        # Two listeners on different ports and a third on the same port at another loopback IP.
        primary=stack.enter_context(sink(ca,key,matrix=matrix))
        alternate=stack.enter_context(sink(ca,key,matrix=matrix,credential=primary[3]))
        second=stack.enter_context(sink(ca,key,matrix=matrix,address="127.0.0.2",credential=primary[3],port=int(primary[1][3])))
        peers=[primary,alternate,second]
        for name in AUTH+MAIL:
            results[name]=[]
            for side in range(len(PASSWORD) if name=="password" else 2):
                with tempfile.TemporaryDirectory() as work:
                    root=Path(work)
                    (root/"private").mkdir(mode=0o700)
                    provider=root/"provider.trace"
                    provider.write_bytes(b"")
                    args=treatment(name,side)
                    web="--webui-host" in args
                    target=2 if name=="smtp-host" and side else int(name=="smtp-port" and side)
                    _,flags,_,secret,*_=peers[target]
                    host=flags[1]
                    for item in peers:
                        item[0].clear()
                    if pinned:
                        peer.flag="smtp-port" if name in MAIL else "mfa-provider"
                        peer.trust=peer.verified=False
                        peer.calls=[]
                        owner=sample()[0]
                        if name in MAIL:
                            owner="alice"
                            (root/".pyicloud").mkdir(mode=0o700)
                            (root/".pyicloud/alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
                        env=dict(isolated(root),FL_PROBE_KEYRING="1",SSL_CERT_FILE=str(ca),FL_MAIL_BIND=host)
                        base=cli(peer.server_port,flags[3])
                    else:
                        if name not in MAIL:
                            owner=secrets.token_hex(14)
                        # Last web login established this disposable profile for the expiry tests.
                        start("matrix-mail" if name in MAIL else "")
                        base=[binary,"direct","--local-ca",str(ca),"--port",str(port)]
                        env=dict(os.environ,PATH="/nonexistent")
                    mapping=dict(owner=owner,primary=primary[1][3],alternate=alternate[1][3])
                    argv=[mapping.get(v,v) for v in args]
                    data=("\n".join(sample()[int(pinned):])+"\n").encode()
                    if name=="username" and not side:
                        data=b""
                        if not pinned:
                            for extra in (["--username"],["--username",""],["--watch-with-interval","2"],["--password","-"],
                                          ["--notification-script","relative"],["--auto-delete"],["--foreign"]):
                                bad=subprocess.run(base+argv+extra,cwd=root,env=env,input=b"",capture_output=True,timeout=5)
                                assert bad.returncode==2 and bad.stdout==b"" and bad.stderr and not trace()
                    if name=="password" and side>=2:
                        identity,credential,code=sample()
                        if side==3:
                            credential="-"
                        elif side==4:
                            credential=secret=sample()[1]+"-wrong"
                        if pinned and side!=3:
                            env["FL_PIPE_PARAMETER"]="1"
                        data=("\n".join([identity,credential,code][(2 if pinned and side==3 else int(pinned)):])+"\n").encode()
                        assert sample()[1] not in argv and secret not in argv
                    if name in MAIL:
                        data=((secret if name!="smtp-password" or side else "wrong")+"\n").encode()
                    elif web:
                        data=b"" if "--mfa-provider" in args else (sample()[2]+"\n").encode()
                    with subprocess.Popen(base+argv,cwd=root,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                        try:
                            ui=browser(p,pinned,host=args[args.index("--webui-host")+1],api="--webui-api" in args,
                                       password_only="--mfa-provider" not in args) if web else []
                            row=observe(p,ui,data,None if pinned else confidential,hidden=secret)
                        finally:
                            if p.poll() is None: p.kill()
                    assert argv==list(p.args[len(base):])
                    if name=="username" and not side:
                        assert not provider.read_bytes() and not any(p.is_file() and p!=provider for p in root.rglob("*"))
                    row.update(source=input_digest(name,side),argv=args,provider=provider.read_text().splitlines(),server=peer.calls.copy() if pinned else trace(),
                               mail=[[i,*event] for i,item in enumerate(peers) for event in item[0]])
                    if name=="password" and side==2:
                        if pinned:
                            peer.calls=[]
                            env.pop("FL_PIPE_PARAMETER")
                        else:
                            start("")
                        reopen=["--auth-only","--no-progress-bar","--username",owner,"--cookie-directory","private","--password-provider","keyring"]
                        with subprocess.Popen(base+reopen,cwd=root,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                            check=observe(p,confidential=None if pinned else confidential)
                        check.update(server=peer.calls.copy() if pinned else trace(),argv=["owner" if v==owner else v for v in reopen])
                        row["reopen"]=check
                        if not pinned:
                            # Additional Direct contract, outside the upstream pair.
                            for payload in (b"", (identity+"\n\n").encode(), data):
                                start("")
                                explicit=base+["--auth-only","--no-progress-bar","--username",secrets.token_hex(14),
                                               "--password-stdin","--mfa-provider","console"]
                                with subprocess.Popen(explicit,cwd=root,env=env,stdin=subprocess.PIPE,
                                                      stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                                    command=Path(f"/proc/{p.pid}/cmdline").read_bytes()
                                    assert command and credential.encode() not in command
                                    result=observe(p,data=payload,confidential=confidential)
                                if payload==data:
                                    assert result["status"]==0 and trace()==row["server"]
                                    assert result["out"]==row["out"] and result["err"]==row["err"]
                                else:
                                    assert result["status"] in (1,130)
                                    assert trace()==row["server"][:int(bool(payload))]
                            start("")
                            # Account-bound saved state cannot be replaced by an explicit fresh login.
                            with subprocess.Popen(explicit,cwd=root,env=env,stdin=subprocess.PIPE,
                                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                                refused=observe(p,data=data,confidential=confidential)
                            assert refused["status"]==1 and not trace()
                            bad=subprocess.run(explicit+["--password","-"],cwd=root,env=env,input=b"",capture_output=True,timeout=5)
                            assert bad.returncode==2 and not trace()
                            confidential(bad.stdout+bad.stderr)
                    row["binding"]=binding(report,name,side,row)
                    results[name].append(row)
                    if os.getenv("DEBUG_OPTION"):
                        print(name,side,row["status"],row["server"],row["provider"],row["mail"],row.get("summary"),flush=True)
    return results
