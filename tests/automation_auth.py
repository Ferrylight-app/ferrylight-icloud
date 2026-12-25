"""One disposable account per test process. No live accounts or external services."""
import base64
import hashlib
import http.client
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode

from automation_study import cli,isolated
from option_matrix import digest
from local_notices import sink
from option_reference import Peer


def sample():
    # Fixed public fixture only. TLS keys, protected profiles and session ids are per run.
    return ("alice@example.invalid","sample-only!A93","123456")


def observe(p,ui=(),data=b"",confidential=None,hidden=None,*,witness=None):
    try:
        out,err=p.communicate(data,timeout=25)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    if confidential: confidential(out+err)
    if hidden: assert hidden.encode() not in out+err
    assert all(v.encode() not in out+err for v in sample()[1:])
    if os.getenv("DEBUG_OPTION"):
        print("observer",p.returncode,len(out),len(err),ui,flush=True)
    row=dict(id=secrets.token_hex(16),status=p.returncode,out=digest(out),err=digest(err),ui=list(ui))
    if witness:
        import stream_capture
        row["body"]=row["out"]
        stream_capture.record("fresh",[row["id"],*witness],p.returncode,out,err)
    if confidential is None:
        row["summary"]=[]
        for line in out.splitlines():
            if b"Authentication completed successfully" in line:
                row["summary"].append("authenticated")
            if b"Sending 'two-step expired' notification via email" in line:
                row["summary"].append("sending")
            if b"Notification of the required MFA failed" in line:
                row["summary"].append("failed")
    return row


def listener(p,host="127.0.0.1"):
    """Read the child's own loopback listening socket. Never consume a pipe."""
    address={"127.0.0.1":"0100007F","127.0.0.2":"0200007F"}[host]
    proc=Path("/proc")/str(p.pid)
    end=time.monotonic()+10
    while time.monotonic()<end:
        assert p.poll() is None
        try:
            owned={os.readlink(fd) for fd in (proc/"fd").iterdir()}
            bound=[r[1].split(":") for line in (proc/"net/tcp").read_text().splitlines()[1:]
                   if (r:=line.split())[3]=="0A" and "socket:["+r[9]+"]" in owned]
        except FileNotFoundError:
            bound=[]
        if bound:
            assert len(bound)==1 and bound[0][0]==address and p.poll() is None
            port=int(bound[0][1],16)
            assert 1024<=port<=65535
            return port
        time.sleep(.05)
    raise TimeoutError("no loopback form")


def browser(p,pinned,cancel=False,*,host="127.0.0.1",api=None,password_only=False,guards=None,ports=None):
    events=[]
    port=listener(p,host)
    if ports is not None and not pinned:ports.append(port)
    origin="http://"+host+":"+str(port)
    def request(path,fields=None):
        import contextlib
        with contextlib.closing(http.client.HTTPConnection(host,port,timeout=4)) as c:
            c.request("GET" if fields is None else "POST",path,None if fields is None else urlencode(fields),
                      {"Origin":origin,"Content-Type":"application/x-www-form-urlencoded"})
            r=c.getresponse()
            body=r.read()
            if not pinned:
                assert r.getheader("Cache-Control")=="no-store"
            assert all(v.encode() not in body for v in sample()[1:])
            if path.startswith("/api/"):
                if fields is not None:
                    assert r.status==405
                    events.append(["POST"+path,r.status])
                    return body
                assert r.status==(200 if api else 404)
                events.append([path,r.status,json.loads(body) if api else None])
            if fields is not None:
                events.append([path,r.status])
            return body
    for field,value in zip(("password","code"),sample()[1:]):
        for _ in range(200):
            body=request("/status" if pinned else "/")
            if b'name="'+field.encode()+b'"' in body:
                break
            time.sleep(.05)
        else:
            raise TimeoutError(field)
        if api is not None:
            if not pinned:
                import contextlib
                with contextlib.closing(http.client.HTTPConnection(host,port,timeout=4)) as connection:
                    connection.request("GET","/api/status",headers={"Host":"foreign.invalid"})
                    denied=connection.getresponse()
                    assert denied.status==403 and not denied.read()
                    guards.append(["foreign-host",denied.status])
            request("/api/status")
            request("/api/activity")
            request("/api/status",{})
            request("/api/activity",{})
        fields={field:value}
        if not pinned:
            fields["nonce"]=re.search(rb'name="nonce" value="([A-Za-z0-9_-]+)"',body)[1].decode()
            if field=="password":
                fields["account"]=sample()[0]
            request("/"+field,dict(fields,nonce="wrong"))
            assert events[-1][1]==403
            if guards is not None: guards.append(events.pop())
        if cancel:
            request("/"+field,dict(fields,cancel="1"))
            assert events[-1][1]==200
            return events
        request("/"+field,fields)
        assert events[-1][1]==200
        if password_only: break
    return events


class Login(Peer):
    def serve(self):
        from srp import _pysrp as srp
        who,secret,code=sample()
        if getattr(self.server,"literal",False): secret="-"
        path=self.path.rsplit("/",1)[1]
        s=self.server
        if path not in ("init","complete"):
            return super().serve()
        data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert data["accountName"]==who
        s.calls.append(path)
        if path=="init":
            srp.rfc5054_enable()
            srp.no_username_in_x()
            salt=secrets.token_bytes(16)
            value=hashlib.pbkdf2_hmac("sha256",hashlib.sha256(secret.encode()).digest(),salt,12000,32)
            n,g=srp.get_ng(srp.NG_2048,None,None)
            v=srp.long_to_bytes(pow(g,srp.gen_x(hashlib.sha256,salt,who,value),n))
            s.verifier=srp.Verifier(who,salt,v,base64.b64decode(data["a"]),srp.SHA256,srp.NG_2048)
            reply=dict(b=base64.b64encode(s.verifier.get_challenge()[1]).decode(),salt=base64.b64encode(salt).decode(),
                       iteration=12000,c="local",protocol="s2k")
        else:
            proof=s.verifier.verify_session(base64.b64decode(data["m1"]))
            if not proof or proof!=base64.b64decode(data["m2"]):
                s.calls.append("invalid-proof")
                self.send_response(401)
                self.end_headers()
                return
            reply={}
        self.send_response(200 if path=="init" else 409)
        self.send_header("Content-Type","application/json")
        self.send_header("scnt","local")
        self.send_header("X-Apple-ID-Session-Id","local")
        self.send_header("X-Apple-Session-Token","disposable")
        self.end_headers()
        self.wfile.write(json.dumps(reply).encode())


    do_GET=do_POST=do_PUT=serve

def reference(names):
    result={}
    with ThreadingHTTPServer(("127.0.0.1",0),Login) as s:
        threading.Thread(target=s.serve_forever,daemon=True).start()
        for name in names:
            with tempfile.TemporaryDirectory() as work:
                root=Path(work)
                env=isolated(root)
                s.trust=s.verified=False
                s.calls=[]
                web=name=="web-login"
                env["FL_PROBE_KEYRING"]="1"
                s.flag="mfa-provider"
                base=[*cli(s.server_port),"-u",sample()[0],"--auth-only"]
                flags=(["--password-provider","webui","--mfa-provider","webui","--webui-host","127.0.0.1"]
                       if web else ["--password-provider","keyring","--password-provider","console","--mfa-provider","console"])
                result[name]=[]
                for i in range(2):
                    s.calls=[]
                    trace=root/"provider.trace"
                    trace.write_bytes(b"")
                    with subprocess.Popen(base+(flags if not i else ["--password-provider","keyring"]),cwd=root,env=env,start_new_session=True,
                                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                        try:
                            ui=browser(p,True) if web and not i else []
                            row=observe(p,ui,b"" if web or i else ("\n".join(sample()[1:])+"\n").encode())
                        finally:
                            if p.poll() is None: p.kill()
                    row["provider"]=trace.read_text().splitlines()
                    assert row["summary"]==["authenticated"]
                    args=p.args[5:]
                    row.update(server=s.calls.copy(),argv=["owner" if x==sample()[0] else x for x in args])
                    result[name].append(row)
                    if os.getenv("DEBUG_OPTION"): print(name,s.calls,flush=True)
        s.shutdown()
    return result


if __name__=="__main__":
    import sys
    reference(sys.argv[1:])


def installed(exe,ca,key,port,root,start,trace,confidential):
    binary=exe.with_name("ferrylight-download")
    endpoint=["direct","--local-ca",str(ca),"--port",str(port)]
    result={}
    for name in ("providers","web-login"):
        web=name=="web-login"
        profile=secrets.token_hex(14)
        base=[binary,*endpoint,"-u",profile,"--auth-only","--no-progress-bar"]
        flags=(["--password-provider","webui","--mfa-provider","webui","--webui-host","127.0.0.1"]
               if web else ["--password-provider","keyring","--password-provider","console","--mfa-provider","console"])
        result[name]=[]
        def run(label,cmd,data=b"",behavior="",browser_input=False,mail=None):
            start(behavior)
            with subprocess.Popen(cmd,cwd=root,env=dict(os.environ,PATH="/nonexistent"),stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                try:
                    ui=browser(p,False,label=="cancel") if browser_input else []
                    row=observe(p,ui,data,confidential)
                finally:
                    if p.poll() is None: p.kill()
            mapping={profile:"owner",str(ca):"cert",str(port):"port"}
            if mail is not None:
                mapping[cmd[cmd.index("--smtp-port")+1]]="smtp"
            row.update(step=label,server=trace(),argv=[mapping.get(str(x),str(x)) for x in cmd[1:]])
            if mail is not None:
                seen,times=mail
                row.update(mail=seen.copy(),delay=[(b-a)//1000000 for a,b in zip(times,times[1:])])
            if os.getenv("DEBUG_OPTION"): print(name,label,row["server"],row.get("mail"),flush=True)
            result[name].append(row)
        run("missing",base)
        data=("\n".join(sample())+"\n").encode()
        if web:
            run("cancel",base+flags,browser_input=True)
            run("empty",base)
        if not web:
            run("cancel",base+flags)
            run("code-error",base+flags,data.replace(b"123456\n",b"123455\n"))
            run("denied",base+flags,data,"deny")
            run("empty",base)
        run("authenticate",base+flags,b"" if web else data,browser_input=web)
        run("restore",base if web else base+flags)
        if web:
            run("logout",[exe,*endpoint,profile,"local-logout"])
            run("cleared",base)
        else:
            name="notification-retry"
            result[name]=[]
            with sink(ca,key) as (seen,opts,_,_,reject,times):
                for label,behavior,status in (("foreign","switch",None),("retry","matrix-mail",451),
                                              ("permanent","matrix-mail",550),("unknown","matrix-mail",0)):
                    seen.clear()
                    times.clear()
                    if status is not None:
                        reject.append(status)
                    run(label,base+opts,behavior=behavior,mail=(seen,times))
                    assert not reject
                    if label=="retry":
                        assert seen==[["refused",True,False,451]] and len(times)==1
                        seen.clear()
                        times.clear()
                        run("redeliver",base+opts,behavior=behavior,mail=(seen,times))
                        assert seen==[["message",True,False]] and len(times)==1
                    elif status is not None:
                        assert seen==[["refused",True,False,status]] and len(times)==1
                    else:
                        assert not seen and not times
            result["public-mail"]=public_mail(ca,key,root,base=base[:-1],start=start,trace=trace,confidential=confidential)
            labelled_mail(ca,key,root,base[:-1],start,trace,confidential)
            run("logout",[exe,*endpoint,profile,"local-logout"])
    return result


def mail_reference(extra=None):
    result=[]
    with tempfile.TemporaryDirectory() as work,ThreadingHTTPServer(("127.0.0.1",0),Peer) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        root=Path(work)
        folder=root/".pyicloud"
        folder.mkdir(mode=0o700)
        ca,key=root/"cert",root/"key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
                        "-addext","subjectAltName=IP:127.0.0.1","-keyout",key,"-out",ca],check=True,stderr=subprocess.DEVNULL)
        with sink(ca,key,matrix="retry") as (seen,flags,_,_,reject,times):
            # One process per attempt. A separate command follows the 451.
            for status in (451,None,550,0):
                if status is not None: reject.append(status)
                (folder/"alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
                server.flag="smtp-port"
                server.calls=[]
                server.trust=server.verified=False
                seen.clear()
                cmd=[*cli(server.server_port,flags[3]),"-u","alice","--auth-only",*flags]
                with subprocess.Popen(cmd,cwd=root,env=dict(isolated(root),SSL_CERT_FILE=str(ca)),stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                    row=observe(p)
                row.update(server=server.calls.copy(),mail=seen.copy(),argv=["smtp" if x==flags[3] else x for x in cmd[5:]])
                if os.getenv("DEBUG_OPTION"): print("mail",server.calls,seen,flush=True)
                result.append(row)
        if extra is not None:
            extra.extend(public_mail(ca,key,root,server=server))
        server.shutdown()
    return result


def public_mail(ca,key,root,*,server=None,base=None,start=None,trace=None,confidential=None):
    """Separate public invocations. Do not mix the Direct-only foreign-owner probes into the pair."""
    import stream_capture
    from automation_study import fingerprint
    rows=[]
    wire=[]
    source=fingerprint("public-mail",os.environ["GITHUB_RUN_ID"],os.environ["GITHUB_RUN_ATTEMPT"])
    with sink(ca,key,wire=wire) as (seen,flags,_,_,reject,times):
        for step,code in zip(("retry","redeliver","permanent","unknown"),(451,250,550,0),strict=True):
            wire.clear()
            seen.clear()
            times.clear()
            if code!=250:reject.append(code)
            if server:
                server.calls=[]
                server.trust=server.verified=False
                server.flag="smtp-port"
                cmd=[*cli(server.server_port,flags[3]),"-u","alice","--auth-only",*flags]
                env=dict(isolated(root),SSL_CERT_FILE=str(ca))
                argv=cmd[5:]
            else:
                start("matrix-mail")
                cmd=[*base,*flags]
                env=dict(os.environ,PATH="/nonexistent")
                argv=cmd[cmd.index("-u"):]
            p=subprocess.run(cmd,cwd=root,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=25)
            if confidential:confidential(p.stdout+p.stderr)
            assert not reject and seen==[["DATA",True,False,code]] and len(times)==len(wire)==1 and wire[0][:4]==seen[0]
            # Only the ephemeral owner alias and bound port are transport roles.
            assert argv[0]=="-u" and argv[2:]==["--auth-only",*flags]
            public=list(argv)
            public[1]="owner"
            public[6]="smtp"
            ident=secrets.token_hex(16)
            stream_capture.record("smtp",[ident,source,step],p.returncode,p.stdout,p.stderr)
            row=dict(id=ident,source=source,step=step,argv=public,status=p.returncode,signal=max(0,-p.returncode),
                     out=digest(p.stdout),err=digest(p.stderr),wire=wire.copy(),server=server.calls.copy() if server else trace())
            stream_capture.observation("smtp","DATA",step,row)
            rows.append(row)
    return rows

def labelled_mail(ca,key,root,base,start,trace,confidential):
    """Additional opt-in only. Never replace the public comparison above."""
    wire=[]
    with sink(ca,key,wire=wire) as (seen,flags,_,_,reject,times):
        profile=base[base.index("-u")+1]
        for label in (profile,"unsafe\nheader","address@example.invalid"):
            start("matrix-mail")
            p=subprocess.run([*base,*flags,"--notification-label",label],cwd=root,env=dict(os.environ,PATH="/nonexistent"),
                             stdin=subprocess.DEVNULL,capture_output=True,timeout=25)
            assert (p.returncode,p.stdout,p.stderr)==(2,b"",b"Invalid direct options\n") and not trace() and not wire
        for code in (451,250,550,0):
            start("matrix-mail")
            if code!=250:reject.append(code)
            p=subprocess.run([*base,*flags,"--notification-label","alice"],cwd=root,env=dict(os.environ,PATH="/nonexistent"),
                             stdin=subprocess.DEVNULL,capture_output=True,timeout=25)
            confidential(p.stdout+p.stderr)
            assert p.returncode==1 and not p.stderr and profile.encode() not in p.stdout
            assert p.stdout.count(b"Sending 'two-step expired' notification via email...")==1
            assert p.stdout.count(b"Notification of the required MFA failed")==int(code!=250)
            assert trace()==[["POST","validate",200]] and not reject and wire[-1][:4]==["DATA",True,False,code]
        assert len(wire)==len(seen)==len(times)==4 and [r[:4] for r in wire]==seen
        assert all(r[4]==expiry_digest() for r in wire)

def expiry_digest():
    return digest(b"Subject: icloud_photos_downloader: Two step authentication has expired\r\n\r\n"
                  b"Hello,\r\n\r\nalice's two-step authentication has expired for the icloud_photos_downloader script.\r\n"
                  b"Please log in to your server and run the script manually to update two-step authentication.\r\n")
