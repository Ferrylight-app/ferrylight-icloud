"""One disposable local provider, one isolated OS vault, no real identifiers or sign-in data."""
import json
import os
import subprocess
import sys
import time

history=[]
fault=""
current=None
last_send=0
frame=None
profile="fixture-login"
proof=os.urandom(20).hex()
access=os.urandom(24).hex()


def handle(handler, action, data):
    global current,last_send,frame
    assert not handler.headers.get("Authorization")
    cookie=handler.headers.get("Cookie")
    history.append(action)
    body=dict(owner=profile)
    status=200
    if action.startswith("fixture/"):
        assert not cookie and data["owner"]==profile
        if action=="fixture/frame":
            frame=os.urandom(12).hex()
            assert data["region"] in ("com","cn")
        else:
            assert frame and data["frame"]==frame
        body["frame"]=frame
        if action=="fixture/signin":
            assert data["proof"]==proof
            status={"throttle":429,"unavailable":503,"wrong":403}.get(fault,409)
            body["adp"]=True
            if fault=="frame":
                body["frame"]="other"
        elif action=="fixture/reauthenticate":
            assert data["proof"]==proof and history[-2].endswith("account/relogin")
            if fault=="reject-proof":
                status=403
            else:
                current=os.urandom(24).hex()
                body.update(token=current,expires=int(time.time())+600,trusted=True)
        elif action=="fixture/web":
            body["approved"]=fault!="denied"
        elif action=="fixture/send":
            if history.count(action)>1:
                assert time.monotonic()-last_send>=1
            last_send=time.monotonic()
            body["cooldown"]=1
            status=503 if fault=="push" else 202
        elif action=="fixture/verify":
            assert data["channel"] in ("device","sms") and data["code"]=="fixture-code"
            status=401 if fault=="expired" else 409 if data["channel"]=="sms" else 200
            body["securityCode"]=dict(valid=fault!="invalid",securityCodeLocked=fault=="locked")
        elif action=="fixture/trust":
            status=403 if fault=="trust" else 200
        elif action=="fixture/finish":
            assert history[-2]=="fixture/trust"
            current=access
            body.update(token=current,expires=int(time.time())+600)
        else:
            assert action=="fixture/frame"
    else:
        assert current and cookie=="X-APPLE-WEBAUTH-TOKEN="+current
        if fault=="revoked":
            status=421
        elif action.endswith("account/relogin"):
            frame=os.urandom(12).hex()
            body["frame"]=frame
        elif action.endswith("account/refresh"):
            current=os.urandom(24).hex()
            body.update(token=current,expires=int(time.time())+600)
            if fault=="other":
                body["owner"]="other"
        else:
            assert action.endswith("zones/list")
            body["zones"]=[]
    handler.send_response(status)
    handler.end_headers()
    handler.wfile.write(json.dumps(body).encode())


def exercise(root,port):
    global fault
    cli=[sys.argv[1],"-u",profile,"--test-ca",str(root/"ca")]
    def check(arg,problem="",code=0,env=None,**values):
        global fault
        fault=problem
        history.clear()
        body=dict(region="cn",channel="sms",proof=proof,code="fixture-code",approve=True,trust=True,resend=False,port=port)
        body.update(values)
        p=subprocess.run([*cli,arg],input=json.dumps(body),text=True,capture_output=True,timeout=10,env=env)
        assert p.returncode==code,(arg,problem,p.stderr)
        assert not p.stdout and all(not v or v not in p.stderr for v in (proof,current,frame,access,"fixture-code"))
    login="--test-sign-in"
    check(login,"",1,port=80)
    assert not history
    for problem in ("frame","wrong","denied","throttle","unavailable","push","invalid","locked","expired","trust"):
        check(login,problem,1,channel="device")
        assert "fixture/finish" not in history
        if problem=="push":
            assert history.count("fixture/send")==1
        check("--auth-only",code=1)
        assert not history
    check(login,code=1,approve=False)
    assert history==["fixture/frame","fixture/signin"]
    check(login,code=1,trust=False)
    assert "fixture/trust" not in history
    check(login,code=1,env=dict(os.environ,DBUS_SESSION_BUS_ADDRESS="unix:path=/nonexistent-vault"))
    check("--auth-only",code=1)
    assert not history
    check(login,resend=True)
    assert history==["fixture/frame","fixture/signin","fixture/web","fixture/send","fixture/send","fixture/verify","fixture/trust","fixture/finish"]
    check("--auth-only")
    print("PASS HTTPS frame binding, ADP permission, throttling and isolated sign-in")
    check("--test-refresh")
    check("--auth-only")
    check("--auth-only","revoked",1)
    check("--auth-only",code=1)
    assert not history
    check(login,channel="device",region="com")
    check("--auth-only")
    print("PASS HTTPS device and SMS challenges, cooldown, invalid code, lock and trust")
    check("--test-refresh","other",1)
    check("--auth-only",code=1)
    assert not history
    check(login)
    check("--logout")
    check("--auth-only",code=1)
    assert not history
    actions = [("login",login,"",0), ("status","--auth-only","",0),
               ("refresh","--test-refresh","",0), ("status","--auth-only","revoked",1),
               ("status","--auth-only","",1), ("login",login,"",0),
               ("logout","--logout","",0), ("status","--auth-only","",1)]
    def notice(kind):
        if kind=="session":
            return (b"Fixture sign-in complete. Session saved in Secret Service.\n",
                    b"Stop active sources before switching sessions.\n")
        if kind=="login":
            return b"Fixture sign-in complete. Session saved in Secret Service.\n",b""
        if kind=="relogin":
            return b"Trusted fixture sign-in complete. New session saved in Secret Service.\n",b""
        raise AssertionError(kind)
    traces = []
    for positional in (False, True, "mobile", "aliases"):
        trace = []
        for name, flag, fault, expected in actions:
            history.clear()
            args = [cli[0],"session",name,*cli[1:]] if positional else [*cli,flag]
            if positional=="aliases":
                alias={"login":["login",profile],"status":["contract-check","--session",profile],
                       "refresh":["live-check","--relogin"],"logout":["session","logout"]}
                args=[cli[0],"--mobile",*alias[name],*cli[1:]]
            if positional=="mobile":
                args.insert(1,"--mobile")
            body = dict(region="cn",channel="sms",proof=proof,code="fixture-code",
                        approve=True,trust=True,resend=False,port=port)
            result = subprocess.run(args,input=json.dumps(body).encode() if name=="login" else proof.encode() if positional=="aliases" and name=="refresh" else b"",
                                    capture_output=True,timeout=10)
            if positional=="aliases" and name=="status" and not expected:
                # A session alone is insufficient for a contract check.
                # This server deliberately returns no private library.
                assert result.returncode==1 and result.stderr==b"Missing\n" and not result.stdout
            elif (positional=="mobile" and name=="login") or (positional=="aliases" and name in ("login","refresh")):
                kind="session" if positional=="mobile" else "relogin" if name=="refresh" else "login"
                assert result.returncode==expected==0 and (result.stdout,result.stderr)==notice(kind)
            else:
                assert result.returncode==expected and not result.stdout
            assert all(not v or v.encode() not in result.stderr+result.stdout for v in (proof,current,frame,access,"fixture-code"))
            trace.append((result.returncode,result.stdout,result.stderr,tuple(history)))
        traces.append(trace)
    assert traces[0]==traces[1]
    for step,base,session in zip(actions,traces[0],traces[2],strict=True):
        if step[0]=="login":
            assert base[1:3]==(b"",b"") and session==(base[0],*notice("session"),base[3])
        else:
            assert session==base
    for step,base,alias in zip(actions,traces[0],traces[3],strict=True):
        if step[0]=="status" and not step[-1]:
            assert base[3]==alias[3] and base[3]
        elif step[0] in ("login","refresh"):
            kind="login" if step[0]=="login" else "relogin"
            transcript=base[3] if kind=="login" else (base[3][0].removesuffix("refresh")+"relogin","fixture/reauthenticate")
            assert base[1:3]==(b"",b"") and alias==(base[0],*notice(kind),transcript)
        else:
            assert base==alias
    import mobile_positive as mobile
    if mobile.active():
        for key,args in [("session",["session","login"]),("login",["login",profile]),
                         ("relogin",["live-check","--relogin"])]:
            history.clear()
            fault=""
            previous=current
            payload=proof.encode() if key=="relogin" else json.dumps(body).encode()
            proc,context=mobile.run(key,cli[0],args,cli[1:],payload)
            assert (proc.stdout,proc.stderr)==notice(key)
            if key=="relogin":
                assert previous!=current and len(history)==2 and history[0].endswith("account/relogin")
                assert history[1]=="fixture/reauthenticate"
            else:
                assert history.count("fixture/finish")==1
            check("--auth-only")
            mobile.record(proc,context,session=key!="relogin",restore=key=="relogin")
        for arg in (b"",b"x"*40,proof.encode(),proof.encode()+b"0"):
            fault="reject-proof"
            history.clear()
            rejected=subprocess.run([cli[0],"--mobile","live-check","--relogin",*cli[1:]],input=arg,capture_output=True,timeout=10)
            assert rejected.returncode==1 and not rejected.stdout and proof.encode() not in rejected.stderr
            assert len(history)==(2 if arg==proof.encode() else 0)
            check("--auth-only")
        check("--logout")
    history.clear()
    for bad in [["login","--test-ca","missing"], ["status","-u",profile], ["other",*cli[1:]], ["login",*cli[1:],"--logout"],
                ["logout","-u","other",*cli[3:]]]:
        result=subprocess.run([cli[0],"session",*bad],stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
        assert result.returncode==2 and not history
    print("PASS session subcommands and flags agree on status, diagnostics, vault and HTTPS effects")
    print("PASS HTTPS vault denial, rotation, cross-process revocation and logout")
