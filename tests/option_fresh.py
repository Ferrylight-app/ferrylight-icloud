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
import time

from automation_auth import Login, browser, cli, isolated, observe, sample
from local_notices import sink
from option_matrix import digest

AUTH=("username","password","password-provider","mfa-provider","webui-api","webui-host")
MAIL=("smtp-host","smtp-port","smtp-username","smtp-password","notification-email")


PASSWORD=("omitted","raw-option","shared-secret","literal-dash","wrong-secret")


def treatment(name,side,reference=True):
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
        if side in (2,4):
            # Both public CLIs read the credential from a pipe through console.
            return args+["--password-provider","console","--cookie-directory","private","--mfa-provider","console"]
        return args+["--password-provider","parameter","--cookie-directory","private"]+["--password","-"]*bool(side)+["--mfa-provider","console"]*(side>=2)
    if name in ("username","password-provider"):
        return args+["--password-provider","keyring"]+["--password-provider","console"]*(name=="username" or side)
    return (args+["--webui-host",host,"--password-provider","webui"]+
            ["--mfa-provider","webui"]*(name!="mfa-provider" or side)+["--webui-api"]*(name=="webui-api" and side))


def input_digest(name,side):
    args=treatment(name,side)
    scope=[args,treatment(name,side,False),PASSWORD[side] if name=="password" else None,"expired" if name in MAIL else "new","invalid" if name=="smtp-password" and not side else "standard",
           digest(Path(__file__).read_bytes())]
    return digest(json.dumps(scope).encode())


def binding(report,name,side,row):
    origin=[report[k] for k in ("revision","run","attempt","program")]
    return digest(json.dumps([origin,name,side,{k:v for k,v in row.items() if k!="binding"}],sort_keys=True).encode())


def check_pipe(p,credential):
    # The launcher execs its interpreter. Linux may expose empty cmdline
    # during exec. Keep stdin closed to input until a real sample is seen.
    marker=credential.encode()
    assert marker and all(marker not in os.fsencode(arg) for arg in p.args)
    deadline=time.monotonic()+2
    while time.monotonic()<deadline and p.poll() is None:
        command=Path(f"/proc/{p.pid}/cmdline").read_bytes()
        if command:
            assert marker not in command
            if b"--password-stdin" in command.split(b"\0"):
                return
        time.sleep(.005)
    raise RuntimeError("no live password-stdin command observed")


def check_form(index, status, actual, pinned, original=None):
    from stream_capture import same

    if type(pinned) is not bool:
        raise AssertionError("invalid form schema")
    if index != "base" and (type(index) is not int or index not in (0, 1, 2)):
        raise AssertionError("invalid form index")
    expected = (["init", "complete", "accountLogin/com", "auth", "PUT-code", "POST-code", "trust", "accountLogin/com"]
                if pinned else [["POST", "init", 200], ["POST", "complete", 409], ["POST", "accountLogin", 200],
                                ["PUT", "securitycode", 200], ["POST", "securitycode", 200], ["GET", "trust", 200],
                                ["POST", "accountLogin", 200]])
    matches = same(actual, expected)
    if index != "base" and matches:
        # The alias must also reproduce the original invocation.
        expected = original
        matches = same(actual, expected)
    if type(status) is int and status == 0 and matches:
        return
    if type(status) is not int:
        code = "invalid"
    elif status < 0:
        code = "signal"
    else:
        code = {0: "ok", 1: "exit1", 2: "exit2"}.get(status, "other")
    if type(actual) is not list or type(expected) is not list:
        raise AssertionError(f"FRESH_FORM {index} {code} different 0")
    sequence = "match" if matches else "different"
    if len(actual) != len(expected):
        sequence = "short" if len(actual) < len(expected) else "long"
    first = "-" if sequence == "match" else next(
        (i for i, (a, b) in enumerate(zip(actual, expected)) if not same(a, b)), min(len(actual), len(expected)))
    raise AssertionError(f"FRESH_FORM {index} {code} {sequence} {first}")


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
        primary=stack.enter_context(sink(ca,key,literal=True,matrix=matrix))
        alternate=stack.enter_context(sink(ca,key,literal=True,matrix=matrix,credential=primary[3]))
        second=stack.enter_context(sink(ca,key,literal=True,matrix=matrix,address="127.0.0.2",credential=primary[3],port=int(primary[1][3])))
        refused_mail=stack.enter_context(sink(ca,key,matrix=matrix))
        for name in AUTH+MAIL:
            results[name]=[]
            for side in range(len(PASSWORD) if name=="password" else 2):
                with tempfile.TemporaryDirectory() as work:
                    root=Path(work)
                    (root/"private").mkdir(mode=0o700)
                    provider=root/"provider.trace"
                    provider.write_bytes(b"")
                    args=treatment(name,side,pinned)
                    web="--webui-host" in args
                    target=2 if name=="smtp-host" and side else int(name=="smtp-port" and side)
                    first=refused_mail if name=="smtp-password" and not side else primary
                    peers=[first,alternate,second]
                    _,flags,_,secret,*_=peers[target]
                    host=flags[1]
                    for item in peers:
                        item[0].clear()
                    if pinned:
                        peer.flag="smtp-port" if name in MAIL else "mfa-provider"
                        peer.literal=name=="password" and side==3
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
                        start("matrix-mail" if name in MAIL else "literal" if name=="password" and side==3 else "")
                        base=[binary,"direct","--local-ca",str(ca),"--port",str(port)]
                        env=dict(os.environ,PATH="/nonexistent")
                    mapping=dict(owner=owner,primary=first[1][3],alternate=alternate[1][3])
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
                        data=("\n".join([identity,credential,code][(2 if pinned and side==3 else int(pinned)):])+"\n").encode()
                        if not pinned and side==3: data=(identity+"\n"+code+"\n").encode()
                        assert sample()[1] not in argv and secret not in argv
                    if name in MAIL:
                        data=b"" if pinned else b"-\n"
                    elif web:
                        data=b"" if "--mfa-provider" in args else (sample()[2]+"\n").encode()
                    with subprocess.Popen(base+argv,cwd=root,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                        guards=[]
                        ports=[]
                        source=input_digest(name,side)
                        try:
                            ui=browser(p,pinned,host=args[args.index("--webui-host")+1],api="--webui-api" in args,
                                       password_only="--mfa-provider" not in args,guards=guards,ports=ports) if web else []
                            row=observe(p,ui,data,None if pinned else confidential,hidden=secret,witness=[name,side,source])
                            row.update(guards=guards,port=ports[0] if ports else None)
                        finally:
                            if p.poll() is None: p.kill()
                    assert argv==list(p.args[len(base):]) and args==treatment(name,side,not pinned)
                    if name=="username" and not side:
                        assert not provider.read_bytes() and not any(p.is_file() and p!=provider for p in root.rglob("*"))
                    row.update(source=input_digest(name,side),argv=args,provider=provider.read_text().splitlines(),server=peer.calls.copy() if pinned else trace(),
                               mail=[[i,*event] for i,item in enumerate(peers) for event in item[0]])
                    if name=="password" and side==2:
                        if pinned:
                            peer.calls=[]
                        else:
                            start("")
                        reopen=["--auth-only","--no-progress-bar","--username",owner,"--cookie-directory","private","--password-provider","keyring"]
                        with subprocess.Popen(base+reopen,cwd=root,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                            check=observe(p,confidential=None if pinned else confidential,witness=["reopen",side,source])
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
                                    check_pipe(p,credential)
                                    result=observe(p,data=payload,confidential=confidential)
                                if payload==data:
                                    assert result["status"]==0 and trace()==row["server"]
                                    assert result["out"]==digest(b'{"index":1,"ok":true}\n')
                                    assert result["err"]==digest(b"")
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
                    if name=="password" and side in (2,4) and not pinned:
                        # Independent Direct-only guard. Exercise an actual private pipe,
                        # never translate a dash or inject the password into argv.
                        start("")
                        isolated_user=secrets.token_hex(14)
                        explicit=base+["--auth-only","--no-progress-bar","--username",isolated_user,
                                       "--password-stdin","--mfa-provider","console"]
                        with subprocess.Popen(explicit,cwd=root,env=env,stdin=subprocess.PIPE,
                                              stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                            check_pipe(p,credential)
                            guard=observe(p,data=data,confidential=confidential,witness=["stdin",side,source])
                        assert trace()==row["server"] and guard["status"]==row["status"]
                        row["stdin"]=dict(guard,server=trace())
                    if name=="password" and side==3:
                        check_form("base", row["status"], row["server"], pinned)
                        # Only a literal sentinel is passed as a parameter. Each
                        # spelling gets fresh storage and a real protocol exchange.
                        j=argv.index("--password")
                        for n,form in enumerate((["-p","-"],["--password=-"],["-p","-","--password","-"])):
                            alias=argv[:j]+form+argv[j+2:]
                            private="alias"+str(n)
                            (root/private).mkdir(mode=0o700)
                            alias[alias.index("private")]=private
                            if pinned:
                                peer.calls=[]
                                peer.trust=peer.verified=False
                            else:
                                start("literal")
                            with subprocess.Popen(base+alias,cwd=root,env=env,stdin=subprocess.PIPE,
                                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                                outcome=observe(p,data=data,confidential=None if pinned else confidential)
                            check_form(n, outcome["status"], peer.calls if pinned else trace(), pinned, row["server"])
                        if not pinned:
                            import pty
                            master,slave=pty.openpty()
                            try:
                                for form in (["--password","-"],["--password-stdin"],["--password","fixture-only"]):
                                    start("never")
                                    bad=subprocess.run(base+argv[:j]+form,cwd=root,env=env,stdin=slave,capture_output=True,timeout=5)
                                    assert bad.returncode==2 and not bad.stdout and bad.stderr==b"Invalid direct options\n" and not trace()
                            finally:
                                os.close(slave)
                                os.close(master)
                    import stream_capture
                    stream_capture.fresh(row,name,side,bound=False)
                    row["binding"]=binding(report,name,side,row)
                    stream_capture.observation("fresh",name,side,row)
                    results[name].append(row)
                    if os.getenv("DEBUG_OPTION"):
                        print(name,side,row["status"],row["server"],row["provider"],row["mail"],row.get("summary"),flush=True)
    return results
