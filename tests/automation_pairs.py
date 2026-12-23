"""Integration observations against pinned offline dependencies and disposable test services."""
import contextlib
import io
import logging
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
from observations import compare,invocation
from pinned_engine import oracle
from icloudpd.base import notificator_builder


def auth_options(cmd,invoke,flags,hook,wire,marker,messages,root):
    cookie=root/"another-profile"
    cookie.mkdir(mode=0o700)
    web=["--mfa-provider","webui","--webui-api","--webui-host","127.0.0.1"]
    cases={"--adp-web-access":[], "--cookie-directory":["--cookie-directory",str(cookie)],
           "-p":["-p","-"],"--password":["--password","-"],
           "--use-os-locale":["--use-os-locale"],"--log-level":[], "--domain":["--domain","cn"],
           "--password-provider":["--password-provider","console"],
           "--mfa-no-auto-push":["--mfa-no-auto-push"],"--mfa-provider":["--mfa-provider","console"],
           "--webui-api":web,"--webui-host":web,"--notification-script":hook}
    for alias in flags[::2]+["--smtp-no-tls"]:
        cases[alias]=flags+["--smtp-no-tls"]
    for alias in ("--smtp-username","--smtp-password"):
        cases[alias]=flags+["--smtp-username","fixture@example.invalid","--smtp-password","-"]
    assert len(cases)==20
    for alias,options in cases.items():
        channel="sms" if "--mfa-no-auto-push" in options else "device"
        fixture=["auth-only",channel]
        extras=["--log-level","error",*options]
        trace=invocation([*cmd,*extras],fixture)
        browser="--webui-api" in options
        result=invoke(extras,web="approve" if browser else "",channel=channel,smtp="--smtp-password" in options,capture=True)
        assert result[1]==b""
        assert not messages and not marker.exists() and wire.history.count("fixture/finish")==1
        status,out,errors,seen,baseline=oracle(["--auth-only","--adp-web-access",*extras],
                                               owner="fixture-login",fixture=fixture)
        assert status==0 and seen==["fixture-login"],alias
        compare("options",alias+".success",(status,out,errors,dict(signins=len(seen),mail=0,hook=False)),
                (*result,dict(signins=wire.history.count("fixture/finish"),mail=len(messages),hook=marker.exists())),
                baseline,trace)


def expiration(cmd,invoke,root):
    script=root/"expired"
    marker=root/"expired-result"
    for mode in ("success","error"):
        key="expiry."+mode
        attempted=root/"expired-attempted"
        script.write_text(f"#!/bin/sh\nprintf x >> {attempted}\n"+("exit 7\n" if mode=="error" else f"printf x >> {marker}\n"))
        script.chmod(0o700)
        options=["--notification-script",str(script)]
        fixture=[key,"expired"]
        def receipt():
            return dict(notified=marker.read_bytes()==b"x" if marker.exists() else False)
        import time
        began=time.time()
        status,out,err,seen,left=oracle(["--auth-only","--adp-web-access",*options],
                                       owner="fixture-login",fixture=fixture,expired=True)
        stopped=time.time()
        assert valid_failure_log(out,err,began,stopped,False,"expired")
        ref=receipt()
        assert attempted.read_bytes()==b"x"
        attempted.unlink()
        marker.unlink(missing_ok=True)
        trial=invocation([*cmd,*options],fixture)
        started=time.time()
        result=invoke(options,1,capture=True)
        finished=time.time()
        assert valid_failure_log(result[1].decode(),result[2],started,finished,False,"expired")
        actual=receipt()
        assert attempted.read_bytes()==b"x"
        attempted.unlink()
        assert seen==["fixture-login"] and actual==ref==dict(notified=mode=="success")
        marker.unlink(missing_ok=True)
        stages=None
        if mode=="success":
            assert ref["notified"] and actual["notified"] and status==result[0]==1
            stages=[["expired","hook-delivered","reaped"] for _ in range(2)]
        compare("automation",key,(status,out,err,ref),(*result,actual),left,trial,stages,dict(windows=[[int(began),int(stopped)],[int(started),int(finished)]]))


def observe(fn,argv,fixture,effects):
    trace=invocation(argv,fixture)
    out,err=io.StringIO(),io.StringIO()
    with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
        try:
            fn()
            status=0
        except (OSError,ValueError,subprocess.TimeoutExpired):
            status=1
    return (status,out.getvalue(),err.getvalue(),effects()),trace


def notifications(adapter):
    logger=logging.Logger("isolated")
    logger.addHandler(logging.NullHandler())
    with tempfile.TemporaryDirectory() as work:
        script=Path(work)/"hook"
        receipt=Path(work)/"delivered"
        for key in ("hook.success","hook.error","smtp.error","smtp-auth.error"):
            mail=key.startswith("smtp")
            auth=key.startswith("smtp-auth")
            count=1
            stages=[]
            attempted=Path(work)/"attempted"
            script.write_text("#!/bin/sh\n"+(f"printf started > {attempted}\nexit 7\n" if key.endswith("error") else f"printf x >> {receipt}\n"))
            script.chmod(0o700)
            pair=[]
            for upstream in (True,False):
                receipt.unlink(missing_ok=True)
                attempted.unlink(missing_ok=True)
                def perform():
                    for _ in range(count):
                        if upstream:
                            notificator_builder(logger,"fixture",user,"fixture" if auth else None,"127.0.0.1",
                                                65535,False,recipient,None,None if mail else str(script))
                        else:
                            delivered=adapter.notify(args,"fixture" if auth else None)
                            assert delivered is key.endswith(".success")
                user="fixture@example.invalid" if auth else None
                recipient="dest@example.invalid" if mail else None
                args=SimpleNamespace(notification_script=None if mail else script,notification_email=recipient,
                                     smtp_host="127.0.0.1",smtp_port=65535,smtp_no_tls=False,smtp_username=user,
                                     notification_email_from=None,username="fixture",test_ca=None)
                with patch("smtplib.SMTP") as smtp:
                    client=smtp.return_value
                    client.__enter__.return_value=client
                    if auth:
                        client.login.side_effect=OSError("denied")
                    elif mail:
                        client.starttls.side_effect=OSError("refused")
                    pair.append(observe(perform,["notificator_builder" if upstream else "notify",key],
                            [key,count],lambda:dict(receipts=receipt.stat().st_size if receipt.exists() else 0,
                            login=client.login.call_count,sent=client.sendmail.call_count)))
                    if key.endswith(".error"):
                        assert not receipt.exists() and not client.sendmail.called
                        if mail:
                            assert client.starttls.call_count==1 and client.login.call_count==int(auth)
                            stages.append(["starttls"]+(["login"] if auth else [])+["refused","returned"])
                        else:
                            assert attempted.read_bytes()==b"started"
                            stages.append(["hook-started","exit-7","returned"])
            (a,left),(b,right)=pair
            compare("automation",key,a,b,left,right,stages or None)


def browser(adapter):
    import http.client
    import json
    import re
    import threading
    from icloudpd.server import create_app
    from icloudpd.status import StatusExchange,Status

    for endpoint in ("/password","/code"):
        for accepted in (False,True):
            body=adapter.acknowledgement(endpoint,"<script>&",accepted)
            assert b"&lt;script&gt;&amp;" in body and b"<script>" not in body
    for key in ("status.error","activity.error","resume.error","cancel.error",
                "approval.success","approval.error","mfa.success","mfa.error",
                "progress.success","progress.error"):
        name,mode=key.split(".")
        positive=mode=="success"
        authentication=name in ("approval","mfa")
        enabled=name not in ("status","activity") and key!="progress.error"
        endpoint={"progress":"/api/status","status":"/api/status","activity":"/api/activity",
                  "approval":"/password","mfa":"/code"}.get(name,"/"+name)
        method="GET" if endpoint.startswith("/api") else "POST"
        fixture=[method,endpoint,enabled,positive]
        state=StatusExchange()
        state.set_global_config(SimpleNamespace(webui_api=enabled))
        if authentication:
            state.set_current_user("fixture")
            challenge=Status.NEED_MFA if name=="mfa" else Status.NEED_PASSWORD
            assert state.replace_status(Status.NO_INPUT_NEEDED,challenge)
        progress=state.get_progress()
        progress.running=True
        progress.photos_count=9
        progress.photos_counter=4
        client=create_app(logging.Logger("offline"),state).test_client()
        args=SimpleNamespace(username=state.get_current_user(),webui_host="127.0.0.1",webui_api=enabled,mfa_provider="webui" if name=="mfa" else "console")
        feed=None if authentication else adapter.Feed()
        if feed:
            feed.snapshot=dict(status="reading",cycles=0)
            feed.counts=(9,4)
        ready=threading.Event()
        class Address(io.StringIO):
            def flush(self):
                ready.set()
        result=[]
        server=threading.Thread(target=lambda:result.append(adapter.approval(args,feed)),daemon=True)
        with contextlib.redirect_stdout(Address()) as stream:
            server.start()
            assert ready.wait(4)
            url=stream.getvalue().strip()
            assert re.fullmatch(r"http://127[.]0[.]0[.]1:[0-9]+",url)
            def request(path,body=None,**headers):
                connection=http.client.HTTPConnection(url[7:],timeout=3)
                connection.request("GET" if body is None else "POST",path,body,
                                   {"Origin":url,"Content-Type":"application/x-www-form-urlencoded",**headers})
                reply=connection.getresponse()
                data=reply.read()
                connection.close()
                return reply.status,data
            nonce=re.search(rb'value="([a-zA-Z0-9_-]+)"',request("/")[1])[1]
            trial=invocation([method,endpoint],fixture)
            form=b"approve="+nonce if positive else b""
            control=name in ("cancel","resume")
            if control:
                assert form==b""
                for headers in ({},{"X-CSRF-Token":"wrong"},{"X-CSRF-Token":nonce.decode(),"Origin":"https://other.invalid"}):
                    assert request(endpoint,form,**headers)==(403,b"")
                    assert not feed.stop.is_set() and not feed.resume.is_set()
                code,body=request(endpoint,form,**{"X-CSRF-Token":nonce.decode()})
                applied=feed.resume.is_set() and feed.stop.is_set()==(name=="cancel")
                assert applied
            else:
                code,body=request(endpoint,None if method=="GET" else form)
            if feed:
                if not control:
                    assert not feed.stop.is_set() and not feed.resume.is_set()
                feed.stop.set()
            elif not positive:
                request("/",b"cancel="+nonce)
            server.join(timeout=3)
            assert not server.is_alive()
        baseline=invocation([method,endpoint],fixture)
        reply=client.open(endpoint,method=method,data={endpoint[1:]:"synthetic"} if positive and authentication else {})
        if positive or control:
            assert code==reply.status_code==200
        else:
            assert code>=400
        def observation(code,raw,action):
            if endpoint.startswith("/api") and code==200:
                raw=json.dumps(json.loads(raw),sort_keys=True)
            return int(code>=400),raw,"",dict(http=code,accepted=action)
        accepted=progress.resume or progress.cancel or (authentication and state.get_payload() is not None)
        traces=None
        if name in ("cancel","resume"):
            assert getattr(progress,name) and applied and form==b"" and body==b"Ok"
            traces=[["empty-post",name,"returned"] for _ in range(2)]
        compare("automation",key,observation(reply.status_code,reply.data,accepted),
                observation(code,body,applied if control else authentication and result==[True]),baseline,trial,traces)


if __name__=="__main__":
    sys.path.insert(0,str(Path("clients").resolve()))
    import automation
    notifications(automation)
    browser(automation)


def valid_failure_log(output,errors,start,end,continuous,message="unavailable"):
    import time
    expected=[message]
    if continuous:
        expected.append("Error processing user alice, continuing with next user...")
    lines=output.splitlines(keepends=True)
    if errors or len(lines)!=len(expected):
        return False
    for line,message in zip(lines,expected):
        if line[19:]!=" ERROR    "+message+"\n":
            return False
        if not any(line[:19]==time.strftime("%Y-%m-%d %H:%M:%S",time.localtime(t)) for t in range(int(start),int(end)+1)):
            return False
    return True


def cycles(cmd,more,mirror,other,select):
    """Run each case afresh. Stop continuous watches after two observed intervals."""
    import time
    import icloudpd.base as engine
    from types import SimpleNamespace
    for key in ("profiles.success","profiles.error","providers.success","providers.error",
                "watch.success","watch.error","retry.success","retry.error","restart.success","restart.error"):
        name,mode=key.split(".")
        positive=mode=="success"
        dual=name=="profiles"
        continuous=positive and name in ("watch","retry")
        fixture=[key,"disposable-vault"]
        flags=["--password-provider","keyring"]
        if name=="providers":
            flags=["--password-provider","keyring" if positive else "invalid"]
        if name=="watch" or continuous:
            flags+=["--watch-with-interval","1" if positive else "-1"]
        extra=more if dual else []
        if dual and not positive:
            extra=["alice" if v=="bob" else v for v in more]
            # The existing second cache belongs to another account. Even
            # with a valid Alice session it must be refused before HTTP.
            calls=select("pair-ok")
            start=len(calls)
            bad=subprocess.run([*cmd,*extra,*flags],input=b"{}",capture_output=True,timeout=20)
            assert bad.returncode==2 and not calls[start:] and not bad.stdout
            same=mirror.parent/"second-alice"
            same.mkdir(mode=0o700)
            single=[str(same) if v==str(mirror) else v for v in cmd]
            subprocess.run([*single,*flags],input=b"{}",capture_output=True,timeout=20,check=True)
            extra=[str(same) if v==str(other) else v for v in extra]
        args=cmd+["--no-progress-bar","--log-level","error"]+extra+flags
        def state():
            return [d.joinpath("ferrylight.state").read_bytes() for d in ((mirror,other,same) if dual and not positive else (mirror,other))]
        before=state()
        calls=select("pair-ok" if dual else "watch-unavailable" if name=="retry" or key=="restart.error" else "ok")
        start=len(calls)
        def events(ending):
            return sum(action.endswith(ending) for action,_ in calls[start:])
        trace=invocation(args,fixture)
        launched=time.time()
        if continuous:
            select.watch_requests.clear()
        if continuous:
            with subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0) as child:
                try:
                    deadline=time.monotonic()+15
                    commits=[]
                    target=mirror/"ferrylight.state"
                    generation=target.stat().st_ino
                    recovered=False
                    while len(commits)<2:
                        assert child.poll() is None and time.monotonic()<deadline
                        if name=="retry" and events("private/zones/list")>=1:
                            select("ok")
                            recovered=True
                        current=target.stat().st_ino
                        if generation!=current:
                            commits.append(current)
                            generation=current
                        time.sleep(.025)
                    starts=select.watch_requests.copy()
                    assert len(starts)==2+int(name=="retry")
                    assert events("changes/zone")==2 and recovered==(name=="retry")
                    child.terminate()
                    stdout,rest=child.communicate(timeout=6)
                    stderr=rest
                    code=child.returncode
                    assert code==130 and (name=="retry" or not stdout)
                finally:
                    if child.poll() is None:
                        child.kill()
        else:
            p=subprocess.run(args,input=b"{}",capture_output=True,timeout=20)
            code,stdout,stderr=p.returncode,p.stdout,p.stderr
            assert bool(code)!=(positive or dual),key
            if key=="providers.error":
                assert code==2 and b"invalid choice: 'invalid'" in stdout and not stderr
                hostile=os.urandom(16).hex()+"\nexample@example.invalid"
                rejected=subprocess.run([*args[:-1],hostile],input=b"{}",capture_output=True,timeout=10)
                assert (rejected.returncode,rejected.stderr)==(code,stderr)
                assert rejected.stdout==stdout.replace(b"'invalid'",b"'<redacted>'")
                for operand in ("unknown","off","unknown@example.invalid","invalid\n"):
                    trial=subprocess.run([*args[:-2],"--password-provider="+operand],input=b"{}",capture_output=True,timeout=10)
                    assert trial.returncode==2 and not trial.stderr
                    label=operand if operand in ("unknown","off") else "<redacted>"
                    assert trial.stdout==stdout.replace(b"'invalid'",repr(label).encode())
                assert not calls[start:]
        finished=time.time()
        assert state()==before
        with tempfile.TemporaryDirectory() as work:
            reference=["-d",work,"--dry-run","--no-progress-bar",*flags]
            if dual:
                reference+=["-u",extra[1],"-d",work,"--dry-run"]
            def fail(seen):
                if (name=="retry" and (not positive or len(seen)==1)) or key=="restart.error":
                    raise engine.PyiCloudFailedLoginException("unavailable")
            pauses=[]
            def tick(seconds):
                assert seconds==1
                pauses.append(seconds)
                if len(pauses)>=(3 if name=="retry" else 2):
                    raise KeyboardInterrupt()
            # Patch only the pinned module's clock. Its scheduling, parser,
            # account traversal and error paths still execute.
            clock=SimpleNamespace(sleep=tick,time=time.time,monotonic=time.monotonic)
            began=time.time()
            with patch.object(engine,"time",clock):
                status,out,err,seen,baseline=oracle(reference,fixture=fixture,failure=fail)
            files=list(Path(work).iterdir())
            assert not files
        if key=="restart.error":
            assert not positive and code!=0
        traces=None
        if continuous:
            assert len(pauses)==(3 if name=="retry" else 2) and seen.count("index")==2
            assert status==code==130 and len(commits)==2 and not files and state()==before
            ref=(["unavailable"] if name=="retry" else [])+["cycle"]*seen.count("index")
            candidate=(["unavailable"] if recovered else [])+["cycle"]*len(commits)
            assert events("private/zones/list")==seen.count("alice")
            traces=[t+["interrupt","reaped"] for t in (ref,candidate)]
        if key=="profiles.error":
            assert seen.count("alice")==2 and status==code==0
            assert events("private/zones/list")==events("changes/zone")==2
            traces=[["duplicate-owner","processed","reaped"] for _ in range(2)]
        timing=None
        if name=="retry" or key=="restart.error":
            stopped=time.time()
            timing=dict(windows=[[int(began),int(stopped)],[int(launched),int(finished)]])
            if continuous:
                from watch_probe import probes
                timing.update(probes=probes(),delays=[b-a for a,b in zip(starts,starts[1:])],ticks=pauses)
            assert valid_failure_log(out,err,began,stopped,continuous)
            assert valid_failure_log(stdout.decode(),stderr,launched,finished,continuous)
            for changed in ("",out.replace("unavailable","timeout"),out+"extra",out[19:],
                            out.replace("continuing","stopping") if continuous else out+out):
                assert not valid_failure_log(changed,"",began,time.time(),continuous)
            assert not valid_failure_log(out,out,began,time.time(),continuous)
            assert not valid_failure_log(out,"",0,1,continuous)
        if key=="providers.error":
            assert (code,stdout,stderr)==(status,out.encode(),err.encode())
        compare("automation",key,(status,out,err,dict(attempts=seen.count("alice")+seen.count("bob"),files=[])),
                (code,stdout,stderr,dict(attempts=events("private/zones/list"),files=[])),baseline,trace,traces,timing)
    select("ok")
