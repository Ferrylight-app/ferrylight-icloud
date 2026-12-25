"""Noninteractive approval, callbacks, rejection and recovery with a disposable HTTPS vault."""
from pathlib import Path
import http.client
import ssl
import base64
import secrets
import json
import os
import re
import socketserver
import subprocess
import sys
import threading
import auth_wire as wire
from observations import invocation


def exercise(root,port):
    cmd=[sys.executable,"-I","clients/automation.py","--client",sys.argv[1],"--test-ca",str(root/"ca"),
         "-u","fixture-login","--auth-only","--adp-web-access"]
    if os.getenv("FL_OPTION_LOG"):
        cmd=cmd[:2]+["clients/downloader.py",str(Path(sys.argv[1]).resolve().parent),"automation"]+cmd[5:]
    mail_secret=secrets.token_hex(16)
    def invoke(extra,code=0,web="",channel="device",smtp=False,capture=False):
        wire.history.clear()
        payload=dict(port=port,proof=wire.proof,channel=channel)
        if smtp:
            payload["smtp_fixture"]=mail_secret
        data=json.dumps(payload).encode()
        with subprocess.Popen(cmd+extra,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            try:
                if web:
                    proc.stdin.write(data)
                    proc.stdin.close()
                    proc.stdin=None
                    if "--log-level" in extra and extra[extra.index("--log-level")+1]=="error":
                        import time
                        banner=b""
                        url="http://127.0.0.1:8080"
                        deadline=time.monotonic()+5
                        # Require a listener owned by the launched process before
                        # sending even a synthetic browser request.
                        while True:
                            assert proc.poll() is None and time.monotonic()<deadline
                            sockets={s.split()[9] for s in Path("/proc/net/tcp").read_text().splitlines()[1:]
                                     if s.split()[1]=="0100007F:1F90" and s.split()[3]=="0A"}
                            if sockets and any(os.path.realpath(f).endswith("socket:["+inode+"]")
                                               for inode in sockets for f in Path(f"/proc/{proc.pid}/fd").iterdir()):
                                break
                            time.sleep(.025)
                    else:
                        banner=proc.stdout.readline()
                        url=banner.decode().strip()
                    assert re.fullmatch("http://127[.]0[.]0[.]1:[0-9]+",url)
                    def request(path,expected,body=None,**headers):
                        http=httpclient(url[7:],timeout=3)
                        http.request("GET" if body is None else "POST",path,body,headers)
                        response=http.getresponse()
                        out=response.read()
                        http.close()
                        assert response.status==expected
                        return out
                    assert request("/status",200)==b'{"status":"waiting"}'
                    request("/",403,Host="outside.invalid")
                    request("/missing",404)
                    form=request("/",200)
                    nonce=re.search(b'value="([a-zA-Z0-9_-]+)"',form)[1]
                    fields={"Content-Type":"application/x-www-form-urlencoded"}
                    body=web.encode()+b"="+nonce
                    request("/",403,body,Origin="http://outside.invalid",**fields)
                    request("/",403,b"approve="+b"."*len(nonce),Origin=url,**fields)
                    assert not wire.history
                    request("/",200,body,Origin=url,**fields)
                    data=None
                out,err=proc.communicate(data,timeout=12)
                if os.getenv("FL_OPTION_LOG") and "--mfa-no-auto-push" in extra and "webui" in extra:
                    assert out==b"--mfa-no-auto-push cannot be combined with --mfa-provider webui, which always sends the prompt to your devices\n"
                    assert not err and proc.returncode==code==2
                elif code==1 and out:
                    assert proc.returncode==code and not err
                    assert re.fullmatch(rb"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ERROR    expired\n",out)
                else:
                    assert proc.returncode==code and not out,(code,proc.returncode)
                assert all(not x or x.encode() not in err for x in (wire.proof,wire.frame,wire.current,mail_secret,"fixture-code"))
                if not code or err==b"Session unavailable\n":
                    from option_runs import observed
                    assert err in (b"Session active\n",b"Session unavailable\n",b"")
                    observed(cmd+extra)
                if capture:
                    stdout=re.sub(rb":[0-9]+$",b":$PORT",banner)+out if web else out
                    return proc.returncode,stdout,err
                return out or err
            finally:
                if proc.poll() is None:
                    proc.kill()
    httpclient=http.client.HTTPConnection
    wire.fault=""
    web=["--mfa-provider","webui","--webui-api","--webui-host","127.0.0.1"]
    for bad in [web+["--mfa-no-auto-push"],["--webui-host","0.0.0.0"],["--smtp-host","outside.invalid"],
                ["--webui-api"],["--domain","other"],["--log-level","trace"],["--mfa-no-auto-push"]]:
        invoke(bad,2)
        assert not wire.history
    invoke(["--password-provider","parameter"],2)
    invoke(["-p","literal"],2)
    invoke(["--password-provider","console","--password-provider","console"],2)
    invoke(["-p","-","--password-provider","keyring","--password-provider","parameter"])
    assert wire.history[-1]=="fixture/finish"
    invoke(["--password-provider","keyring"])
    assert wire.history and all(not x.startswith("fixture/") for x in wire.history)
    first,second=root/"primary",root/"secondary"
    for path in [first,second]:
        path.mkdir(mode=0o700)
    def profile(path):
        return ["--cookie-directory",str(path),"--password-provider","keyring"]
    invoke(["--cookie-directory",str(first),"-p","-"])
    invoke(profile(first))
    assert wire.history and not any(x.startswith("fixture/") for x in wire.history)
    invoke(profile(second),1)
    assert not wire.history
    marker=second/".fixture-namespace"
    marker.write_bytes((first/marker.name).read_bytes())
    invoke(profile(second),1)
    assert not wire.history
    marker.unlink()
    marker.symlink_to(first/marker.name)
    invoke(profile(second),1)
    assert not wire.history
    marker.unlink()
    pair=cmd+["--cookie-directory",str(first),"-u","fixture-login","--cookie-directory",str(second),
              "--password-provider","keyring","--password-provider","parameter","-p","-"]
    def batch(args,items,status,err):
        wire.history.clear()
        result=subprocess.run(args,input=json.dumps(dict(profiles=items)).encode(),capture_output=True,timeout=20)
        assert (result.returncode,result.stdout,result.stderr)==(status,b"",err)
    payload=dict(port=port,proof=wire.proof,channel="device")
    batch(pair,[payload],2,b"")
    assert not wire.history
    batch(pair,[payload,dict(payload,proof="bad")],2,b"")
    assert not wire.history
    batch(pair,[payload,dict(payload,port=1)],2,b"")
    assert not wire.history
    batch([str(first) if v==str(second) else v for v in pair],[payload,payload],2,b"Invalid arguments\n")
    assert not wire.history
    batch(pair,[{},payload],0,b"Session active\n"*2)
    assert wire.history.count("fixture/finish")==1 and wire.history[-1]=="fixture/finish"
    invoke(profile(second))
    assert not any(x.startswith("fixture/") for x in wire.history)
    print("PASS isolated provider chain, two profile leases and malformed batch preflight")
    invoke(web,130,"cancel")
    assert not wire.history
    invoke(web+["--domain","cn"],0,"approve")
    assert wire.history[-1]=="fixture/finish"
    assert not invoke(["--use-os-locale","--log-level","error","--mfa-no-auto-push"],channel="sms")
    assert wire.history.count("fixture/send")==1

    messages=[]
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(root/"cert",root/"key")
    auth=[]
    reject=False
    enable_tls=False
    class SMTP(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(4)
            self.wfile.write(b"220 localhost\r\n")
            while True:
                line=self.rfile.readline(512)
                if line.lower().startswith(b"quit"):
                    self.wfile.write(b"221 bye\r\n")
                    return
                if not line:
                    return
                if enable_tls and line.lower().startswith(b"ehlo"):
                    capabilities=b"AUTH PLAIN" if isinstance(self.connection,ssl.SSLSocket) else b"STARTTLS"
                    self.wfile.write(b"250-localhost\r\n250 "+capabilities+b"\r\n")
                    continue
                if enable_tls and line.lower().startswith(b"starttls"):
                    self.wfile.write(b"220 ready\r\n")
                    self.connection=tls.wrap_socket(self.connection,server_side=True)
                    self.rfile=self.connection.makefile("rb")
                    self.wfile=self.connection.makefile("wb",buffering=0)
                    continue
                if line.startswith(b"AUTH PLAIN "):
                    assert isinstance(self.connection,ssl.SSLSocket)
                    assert base64.b64decode(line.split()[2])==b"\0fixture@example.invalid\0"+mail_secret.encode()
                    if reject:
                        self.wfile.write(b"535 denied\r\n")
                        continue
                    auth.append(True)
                    self.wfile.write(b"235 authenticated\r\n")
                    continue
                if line.startswith(b"data"):
                    self.wfile.write(b"354 go\r\n")
                    lines=[]
                    for _ in range(32):
                        part=self.rfile.readline(512)
                        if part==b".\r\n":
                            break
                        lines.append(part)
                    messages.append(b"".join(lines))
                self.wfile.write(b"250 ok\r\n")

    with socketserver.TCPServer(("127.0.0.1",0),SMTP) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            flags=["--smtp-host","127.0.0.1","--smtp-port",str(server.server_address[1]),
                   "--notification-email","target@example.invalid","--notification-email-from","source@example.invalid"]
            script=root/"hook"
            marker=root/"hook-result"
            script.write_text("#!/bin/sh\ntest -z \"$DBUS_SESSION_BUS_ADDRESS$FL_FIRST$HOME\" || exit 4\nprintf ok > "+str(marker)+"\n")
            script.chmod(0o700)
            hook=["--notification-script",str(script)]
            invoke(flags+["--smtp-no-tls",*hook])
            assert not messages and not marker.exists()
            if os.environ.get("COMPARE_REFERENCE")=="1":
                from automation_pairs import auth_options
                auth_options(cmd,invoke,flags,hook,wire,marker,messages,root)
            wire.fault="expired"
            if os.environ.get("COMPARE_REFERENCE")=="1":
                from automation_pairs import expiration
                expiration(cmd,invoke,root)
            invoke(flags,1)
            assert not messages
            plain_trace=invocation([*cmd,*flags,"--smtp-no-tls",*hook],"expiry")
            assert invoke([*flags,"--smtp-no-tls",*hook],1).endswith(b" ERROR    expired\n")
            assert marker.read_bytes()==b"ok" and len(messages)==1
            msg=messages[0]
            assert b"target@example.invalid" in msg and b"source@example.invalid" in msg
            assert not any(v.encode() in msg for v in (wire.proof,wire.current,wire.frame,"fixture-code"))
            secure=flags+["--smtp-password","-","--smtp-username","fixture@example.invalid"]
            invoke(secure+["--smtp-no-tls"],2,smtp=True)
            invoke(secure,2)
            assert not auth
            enable_tls=True
            secure_trace=invocation([*cmd,*secure],"expiry")
            assert invoke(secure,1,smtp=True).endswith(b" ERROR    expired\n")
            reject=True
            assert invoke(secure,1,smtp=True)==b"Automation failed\n"
            reject=False
            assert auth==[True] and len(messages)==2 and mail_secret.encode() not in messages[1]
            # Record the successful TLS delivery only after the receiver
            # confirms authentication and message arrival. A failed
            # login or the expiry diagnostic alone cannot earn credit.
            from option_runs import observed as record_delivery
            record_delivery(cmd+secure)
            if os.environ.get("COMPARE_REFERENCE")=="1":
                from unittest.mock import patch
                import logging
                import email.utils
                from icloudpd.email_notifications import send_2sa_notification
                from observations import compare
                def receipt(raw):
                    msg=email.message_from_bytes(raw)
                    assert email.utils.parsedate_to_datetime(msg["Date"]).utcoffset().total_seconds()==0
                    del msg["Date"]
                    return sorted(msg.items()),msg.get_payload().replace("\r\n","\n").rstrip("\n")
                for i,key in enumerate(("smtp","smtp-auth")):
                    with patch("smtplib.SMTP") as sink:
                        ref_trace=invocation(["send_2sa_notification",str(bool(i))],"expiry")
                        send_2sa_notification(logging.getLogger(), "fixture-login",
                                "fixture@example.invalid" if i else None,mail_secret if i else None,
                                "127.0.0.1",server.server_address[1],not i,
                                "target@example.invalid","source@example.invalid")
                        send=sink.return_value.sendmail
                        send.assert_called_once()
                        expected=receipt(send.call_args.args[2].encode())
                        observed=receipt(messages[i])
                        assert expected==observed
                        assert sink.return_value.login.call_count==i
                        compare("automation",key+".success",(0,"","",expected),(0,"","",observed),ref_trace,[plain_trace,secure_trace][i])
            for exit_code in (3,19):
                script.write_text(f"#!/bin/sh\nexit {exit_code}\n")
                assert invoke(hook,1).endswith(b" ERROR    expired\n")
            script.write_text("#!/bin/sh\nsleep 30\n")
            assert invoke(hook,1)==b"Automation failed\n"
            script.chmod(0o755)
            assert invoke(hook,1)==b"Automation failed\n"
            assert invoke(secure+hook,1,smtp=True)==b"Automation failed\n"
            assert auth==[True,True] and len(messages)==3
            assert mail_secret.encode() not in messages[2]
            script.chmod(0o700)
            script.write_text("#!/bin/sh\nprintf once >> "+str(marker)+"\n")
            implicit=[*flags[:4],"--smtp-password","-","--smtp-username","fixture@example.invalid"]
            assert invoke(implicit,1,smtp=True).endswith(b" ERROR    expired\n")
            assert auth==[True]*3 and len(messages)==4 and mail_secret.encode() not in messages[3]
            assert b"From: iCloud Photos Downloader <fixture@example.invalid>" in messages[3]
            assert b"To: fixture@example.invalid" in messages[3]
            enable_tls=False
            assert invoke(secure+hook,1,smtp=True)==b"Automation failed\n"
            assert marker.read_bytes()==b"okonce" and len(messages)==4
            wire.fault=""
            invoke([])
        finally:
            server.shutdown()
    print("PASS local approval UI, HTTP origin, expiry hook, timeout, SMTP refusal and recovery")


def watch(root,owner,canary,select):
    import time
    mirror=root/"mirror"
    mirror.mkdir(mode=0o700)
    profiles=root/"leases"
    profiles.mkdir(mode=0o700)
    cmd=[sys.executable,"-I","clients/automation.py","--client",sys.argv[1],"--test-ca",str(root/"ca"),
         "-u",owner,"--directory",str(mirror),"--cookie-directory",str(profiles)]
    if os.getenv("FL_OPTION_LOG"):
        cmd=cmd[:2]+["clients/downloader.py",str(Path(sys.argv[1]).resolve().parent),"automation"]+cmd[5:]
    def once(args,code):
        p=subprocess.run(cmd+args,input=b"{}",capture_output=True,timeout=20)
        assert p.returncode==code and not p.stdout and canary.encode() not in p.stderr,(p.returncode,p.stderr)
        return p.stderr
    for duration in (-1,-37,-86400):
        p=subprocess.run(cmd+["--watch-with-interval",str(duration)],input=b"{}",capture_output=True,timeout=10)
        assert p.returncode==2 and not p.stderr
        assert p.stdout==f"argument --watch-with-interval: {duration} is negative\n".encode()
    for rejected in ("-86401",canary):
        assert once(["--watch-with-interval",rejected],2)==b"Invalid arguments\n"
    once(["--password-provider","parameter"],2)
    once(["--watch-with-interval","1","--auth-only"],2)
    profiles.chmod(0o755)
    once([],1)
    profiles.chmod(0o700)
    assert not list(mirror.iterdir())
    other=root/"mirror2"
    other.mkdir(mode=0o700)
    lease=root/"lease2"
    lease.mkdir(mode=0o700)
    more=["-u","bob","-d",str(other),"--cookie-directory",str(lease)]
    once(["-u","bob"],2)
    once(["-u","bob","-d",str(mirror),"--cookie-directory",str(lease)],2)
    once(["-u","alice","-d",str(other),"--cookie-directory",str(lease)],2)
    select("watch-unavailable")
    result=subprocess.run(cmd+["--no-progress-bar","--log-level","error"],input=b"{}",capture_output=True,timeout=20)
    assert result.returncode==1 and not result.stderr
    assert re.fullmatch(rb"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ERROR    unavailable\n",result.stdout)
    assert not list(mirror.iterdir())
    select("pair-retry")
    with subprocess.Popen(cmd+more+["--webui-api","--watch-with-interval","1"],stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE) as pair:
        try:
            url=pair.stdout.readline().decode().strip()
            assert re.fullmatch("http://127[.]0[.]0[.]1:[0-9]+",url)
            for phase in ("retry","idle"):
                end=time.monotonic()+15
                while True:
                    conn=http.client.HTTPConnection(url[7:],timeout=3)
                    conn.request("GET","/status")
                    data=conn.getresponse().read()
                    conn.close()
                    assert all(x.encode() not in data for x in ("alice","bob",str(root),canary))
                    rows=json.loads(data).get("profiles",[])
                    if [x["status"] for x in rows]==[phase,"idle"]:
                        break
                    assert time.monotonic()<end,rows
                    time.sleep(.04)
                assert rows[0]["cycles"]==int(phase=="idle") and rows[1]["cycles"]>=1
                select("pair-ok")
            pair.terminate()
            out,err=pair.communicate(timeout=6)
            assert pair.returncode==130 and not out and canary.encode() not in err
        finally:
            if pair.poll() is None:
                pair.kill()
    before=[(d/"ferrylight.state").read_bytes() for d in (mirror,other)]
    assert before[0]!=before[1]
    once(more+["--no-progress-bar"],0)
    assert before==[(d/"ferrylight.state").read_bytes() for d in (mirror,other)]
    print("PASS per-profile retry, dashboard redaction, interruption and dual cache restart")
    if os.environ.get("COMPARE_REFERENCE")=="1":
        from automation_pairs import cycles
        cycles(cmd,more,mirror,other,select)
    select("watch-unavailable")
    with subprocess.Popen(cmd+["--webui-api","--watch-with-interval","1"],stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
        try:
            url=child.stdout.readline().decode().strip()
            assert re.fullmatch("http://127[.]0[.]0[.]1:[0-9]+",url)
            def request(path,body=None,origin=None,code=200):
                conn=http.client.HTTPConnection(url[7:],timeout=3)
                headers={} if body is None else {"Content-Type":"application/x-www-form-urlencoded","Origin":origin}
                conn.request("GET" if body is None else "POST",path,body,headers)
                reply=conn.getresponse()
                content=reply.read()
                conn.close()
                assert reply.status==code and canary.encode() not in content
                return content
            def until(status,n):
                end=time.monotonic()+15
                while time.monotonic()<end:
                    state=json.loads(request("/status"))
                    if state["status"]==status and state["cycles"]>=n:
                        return
                    time.sleep(.04)
                raise AssertionError(state)
            until("retry",0)
            token=re.search(b'value="([a-zA-Z0-9_-]+)"',request("/"))[1]
            request("/resume",b"resume="+token,"http://outside.invalid",403)
            request("/cancel",b"resume="+token,url,403)
            request("/resume",b"resume="+b"."*len(token),url,403)
            select("ok")
            probes={}
            probes["resume"]=invocation(["POST","/resume"],"watch")
            resumed=request("/resume",b"resume="+token,url)
            assert resumed==b"Ok"
            until("idle",2)
            once([],1)
            token=re.search(b'value="([a-zA-Z0-9_-]+)"',request("/"))[1]
            request("/",b"cancel="+token,"http://outside.invalid",403)
            request("/",b"approve="+token,url,403)
            probes["status"]=invocation(["GET","/api/status"],"watch")
            status=json.loads(request("/api/status"))
            total=status["progress"]["photos_count"]
            assert total==2 and status["progress"]["photos_counter"]==total
            assert status["progress"]["photos_percent"]==100
            probes["activity"]=invocation(["GET","/api/activity"],"watch")
            activity=json.loads(request("/api/activity"))
            for limit in ("0","-1","bad","999"):
                assert activity==json.loads(request("/api/activity?limit="+limit))=={"total":0,"files":[]}
            probes["cancel"]=invocation(["POST","/cancel"],"watch")
            cancelled=request("/cancel",b"cancel="+token,url)
            assert cancelled==b"Ok"
            if os.environ.get("COMPARE_REFERENCE")=="1":
                from icloudpd.server import create_app
                from icloudpd.status import StatusExchange
                from types import SimpleNamespace
                import logging
                from observations import compare
                state=StatusExchange()
                state.set_global_config(SimpleNamespace(webui_api=True))
                progress=state.get_progress()
                progress.waiting=1
                # The fixture initially lists a and b. Its delta replaces a with new.
                progress.photos_count=2
                progress.photos_counter=2
                client=create_app(logging.getLogger("offline"),state).test_client()
                for key,value in (("status",status),("activity",activity)):
                    trace=invocation(["GET","/api/"+key],"watch")
                    response=client.get("/api/"+key)
                    assert response.status_code==200 and response.json==value
                    compare("automation",key+".success",(0,"","",[response.status_code,response.json]),
                            (0,"","",[200,value]),trace,probes[key])
                for key,value in (("resume",resumed),("cancel",cancelled)):
                    trace=invocation(["POST","/"+key],"watch")
                    response=client.post("/"+key)
                    assert getattr(progress,key) and response.status_code==200 and response.data==value
                    compare("automation",key+".success",(0,response.data,"",[response.status_code]),
                            (0,value,"",[200]),trace,probes[key])
            out,err=child.communicate(timeout=6)
            assert child.returncode==130 and not out and b"retry 0" in err and b"idle 2" in err
            assert canary.encode() not in err
        finally:
            if child.poll() is None:
                child.kill()
    state=mirror/"ferrylight.state"
    old=state.read_bytes()
    assert not once(["--no-progress-bar"],0) and state.read_bytes()==old
    select("expired")
    script=root/"watch-hook"
    receipt=root/"watch-result"
    import shlex
    script.write_text("#!/bin/sh\nprintf x >> "+shlex.quote(str(receipt))+"\n")
    script.chmod(0o700)
    assert b"expired" in once(["--watch-with-interval","1","--notification-script",str(script)],1)
    assert receipt.read_bytes()==b"x" and state.read_bytes()==old
    select("ok")
    assert not list(profiles.iterdir())
    print("PASS watch retry, cache restart, profile exclusion and dashboard cancellation")
