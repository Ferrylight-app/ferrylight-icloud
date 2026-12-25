"""Independently check both CLI executions before recording any paired diagnostics."""
import json
import re
from automation_study import fingerprint, picture, digest, OWNERS
from acceptance import AUTOMATION,SOURCE
from delivery import require

EMPTY=digest(b"")
SYNC={"multi-sync","multi-watch","watch-sync"}
AUTH={"providers","web-login","notification-retry"}
CONSOLE="--password-provider keyring --password-provider console --mfa-provider console".split()
WEB="--password-provider webui --mfa-provider webui --webui-host 127.0.0.1".split()
MAIL=("--smtp-host 127.0.0.1 --smtp-port smtp --notification-email target@example.invalid "
      "--notification-email-from source@example.invalid").split()


def timing(values,count):
    require(type(values) is list and len(values)==count and all(type(t) is int and 1000<=t<10000 for t in values))


def transfers(name,rows,reference):
    watch=name=="watch-sync"
    cycles=name=="multi-watch"
    require(len(rows)==(3 if watch else 2))
    suffix=".JPG" if reference else ".original"
    current=[]
    for i,r in enumerate(rows):
        running=not i and (watch or cycles)
        owners=OWNERS[:1] if watch else OWNERS[1:2] if cycles and i else OWNERS
        args=["--password-provider","keyring"] if reference else ["gateway","--allow-loopback"]
        args+=["--folder-structure","none","--no-progress-bar"]
        for owner in owners:
            args+=["-u",owner,"-d",owner]
            if not reference:
                args+=["--session",owner+".json"]
        if running:
            args+=["--watch-with-interval","1"]
        require(r["argv"]==args and r["before"]==current)
        code=-2 if running else int(not watch and not i)
        require(r["status"]==code and r["signal"]==(2 if running else None))
        if reference:
            require(r["out"]!=EMPTY and (r["err"]!=EMPTY)==running)
            passes={"multi-sync":[1,3],"multi-watch":[8,1],"watch-sync":[3,1,1]}
            require(type(r["passes"]) is int and r["passes"]==passes[name][i] and r["interrupted"] is running)
        else:
            require(r["out"]==EMPTY and r["err"]==(digest(b"Denied\n") if not watch and not i else EMPTY))
        if watch:
            events=["alice/validate"]
            if not i:
                events+=["alice/asset","alice/validate","alice/second","alice/validate"]
            if i==2:
                events.append("alice/third")
            timing(r["intervals"],2 if not i else 0)
            current=[["alice",key+suffix,digest(picture(idx))] for key,idx in
                     [("asset",0),("second",3),("third",4)][:3 if i==2 else 2]]
        else:
            events=[]
            for owner in owners:
                if not i and owner=="bob":
                    events.append("bob/403")
                    if not cycles:
                        break
                    continue
                events.append(owner+"/validate")
                file=[owner,"asset"+suffix,digest(picture(OWNERS.index(owner)))]
                if file not in current:
                    current=sorted(current+[file])
                    events.append(owner+"/asset")
            if cycles and not i:
                events+=["alice/validate","bob/validate","bob/asset","carol/validate"]
                events+=[owner+"/validate" for owner in OWNERS]
                timing(r["intervals"][2::3],2)
                current=sorted(current+[["bob","asset"+suffix,digest(picture(1))]])
            require(len(r["intervals"])==sum(e.endswith(("/403","/validate")) for e in events)-1)
            require(all(type(t) is int and 0<=t<20000 for t in r["intervals"]))
        require(r["after"]==current and r["server"]==events)


def line(obj):
    return digest((json.dumps(obj,separators=(",",":"),sort_keys="stage" in obj)+"\n").encode())


def login(name,rows,reference):
    web=name=="web-login"
    mail=name=="notification-retry"
    flags=WEB if web else CONSOLE
    if reference:
        require(len(rows)==(4 if mail else 2))
        for i,r in enumerate(rows):
            args=["-u","alice" if mail else "owner","--auth-only"]
            require(r["argv"]==args+(MAIL if mail else ["--password-provider","keyring"] if i else flags))
            require(r["out"]!=EMPTY and r["status"]==int(mail))
            if mail:
                require(r["err"]!=EMPTY)
                require(r["summary"]==(["sending"] if i==1 else ["sending","failed"]))
            else:
                require(r["provider"]==([] if i or web else ["miss","miss"]))
                require(r["summary"]==["authenticated"])
            require(r["ui"]==([["/password",200],["/code",200]] if web and not i else []))
            if mail:
                require(r["server"]==["validate/com","auth","PUT-code"])
                require(r["mail"]==([["received",True,False,True]] if i==1 else [["refused",True,False,(451,None,550,0)[i]]]))
            else:
                login_steps=["init","complete","accountLogin/com"]+([] if web else ["auth"])
                login_steps+=["PUT-code","POST-code","trust","accountLogin/com"]
                require(r["server"]==(["validate/com"] if i else login_steps))
                require((r["err"]==EMPTY)==(web or bool(i)))
        return
    plan=("foreign retry redeliver permanent unknown logout" if mail else "missing cancel empty authenticate restore logout cleared"
          if web else "missing cancel code-error denied empty authenticate restore").split()
    require([x["step"] for x in rows]==plan)
    start=[["POST","init",200],["POST","complete",409],["POST","accountLogin",200],["PUT","securitycode",200]]
    correct=start+[["POST","securitycode",200]]
    verify=[["POST","validate",200]]
    for r in rows:
        k=r["step"]
        endpoint="direct --local-ca cert --port port".split()
        args=endpoint+["-u","owner","--auth-only","--no-progress-bar"]
        code=1
        calls=[]
        ui=[]
        reply=dict(index=1,ok=False)
        if k=="logout":
            args=endpoint+["owner","local-logout"]
            code=0
            reply=dict(ok=True,authenticated=False,codeAccepted=False,stage="local-logout",localCleared=True,remote="not-requested")
        elif mail:
            args+=MAIL
            calls=verify
            received=[]
            if k=="redeliver":
                received=[["message",True,False]]
                reply["notified"]=True
            elif k!="foreign":
                received=[["refused",True,False,{"retry":451,"permanent":550,"unknown":0}[k]]]
                reply["notified"]=False
            require(r["mail"]==received)
            timing(r["delay"],0)
        elif k=="restore":
            args+=[] if web else flags
            calls=verify
            code=0
            reply["ok"]=True
        elif k in ("cancel","authenticate","denied","code-error"):
            args+=flags
            if web:
                ui=[["/password",403],["/password",200]]
            if k=="cancel":
                code=130
                reply=None
            elif k=="authenticate":
                calls=correct+[["GET","trust",200],["POST","accountLogin",200]]
                code=0
                reply["ok"]=True
                if web:
                    ui+=[["/code",403],["/code",200]]
            elif k=="denied":
                calls=correct+[["GET","trust",403]]
            else:
                calls=start+[["POST","securitycode",401]]
        require(r["status"]==code and r["server"]==calls and r["ui"]==ui and r["argv"]==args)
        require(r["out"]==(line(reply) if reply else EMPTY) and r["err"]==EMPTY)


def audit(reports,native):
    seen=set()
    for data,program,ref in zip(reports,(SOURCE[AUTOMATION],native["launcher"]),(True,False),strict=True):
        meta={k:native[k] for k in ("revision","run","attempt")}
        if not ref:
            # The installed collector commits to the unmodified upstream file
            # before running any candidate command. The job seals both files.
            meta["reference"]=digest(json.dumps(reports[0]).encode())
        require(data==dict(program=program,cases=data["cases"],smtp=data["smtp"],**meta))
        smtp(data["smtp"],native,ref,seen)
        require(set(data["cases"])==SYNC|AUTH)
        for name,rows in data["cases"].items():
            src=fingerprint(name,native["run"],native["attempt"])
            for i,r in enumerate(rows):
                keys=set("id status out err server argv source seal".split())
                if name in SYNC:
                    keys.update(("after","before","intervals","signal"))
                    if ref:
                        keys.update(("passes","interrupted"))
                else:
                    keys.add("ui")
                    if ref:
                        keys.add("summary")
                        if name!="notification-retry":
                            keys.add("provider")
                    if not ref:
                        keys.add("step")
                    if name=="notification-retry" and r.get("step")!="logout":
                        keys.add("mail")
                        if not ref:
                            keys.add("delay")
                require(set(r)==keys)
                require(r["source"]==src and type(r["status"]) is int and r["id"] not in seen and re.fullmatch("[a-f0-9]{32}",r["id"]))
                seen.add(r["id"])
                require(all(re.fullmatch("[a-f0-9]{64}",r[k]) for k in ("out","err")))
                require(r["seal"]==seal(native["revision"],program,i,r))
                if name in SYNC:
                    require(type(r["signal"]) in (int,type(None)))
                else:
                    require(all(type(x[1]) is int for x in r["ui"]))
                    if not ref:
                        require(all(type(x[2]) is int for x in r["server"]))
                    for event in r.get("mail",[]):
                        require(type(event[1]) is bool and type(event[2]) is bool)
                        if len(event)==4:
                            require(type(event[3]) is (int if event[0]=="refused" else bool))
            (transfers if name in SYNC else login)(name,rows,ref)


def seal(sha,program,i,row):
    return digest(json.dumps([sha,program,i,{k:v for k,v in row.items() if k!="seal"}],separators=(",",":"),sort_keys=True).encode())


def identity(binary,package,observed):
    require(binary.startswith(b"\x7fELF") and observed==digest(binary))
    require(re.fullmatch(r"[a-f0-9]{64}",package))
    require(re.findall(rb"fl-package-v1-([a-f0-9]{64})",binary)==[package.encode()])


def check(root,native,decode):
    reports=[decode((root/("automation-"+key+".json")).read_bytes()) for key in ("reference","installed")]
    require(reports[1]["reference"]==digest((root/"automation-reference.json").read_bytes()))
    package=digest((root/"ferrylight-icloud-0.1.0.crate").read_bytes())
    require(reports[1].pop("archive")==native["archive"]==package)
    for exe in ("cloud","fetch","download"):
        binary=(root/(exe+".bin")).read_bytes()
        observed=reports[1]["program"] if exe=="download" else reports[1].pop(exe)
        identity(binary,package,observed)
        require(("fl-role-v1-ferrylight-"+exe).encode() in binary)
        if exe=="cloud":
            require(observed==native["program"])
    audit(reports,native)
    compare(*[report["cases"] for report in reports])
    return reports


def compare(upstream,client):
    """Only compare effects after both protocol-specific checks have succeeded."""
    for name in SYNC:
        for i,(left,right) in enumerate(zip(upstream[name],client[name],strict=True)):
            require(left["source"]==right["source"])
            for state in ("before","after"):
                def assets(r):
                    return [(user,path.rsplit(".",1)[0],sha) for user,path,sha in r[state]]
                require(assets(left)==assets(right))
            require(left["signal"]==right["signal"])
            require(left["status"]==right["status"])
            require(left["server"]==right["server"])
    for name in ("providers","web-login"):
        runs={x["step"]:x for x in client[name]}
        for ref,step in zip(upstream[name],("authenticate","restore"),strict=True):
            actual=runs[step]
            require(ref["source"]==actual["source"] and ref["status"]==actual["status"]==0)
            require(ref["ui"]==[event for event in actual["ui"] if event[1]==200])
    first,second,permanent,unknown=upstream["notification-retry"]
    for row,label in ((permanent,"permanent"),(unknown,"unknown")):
        peer=next(item for item in client["notification-retry"] if item["step"]==label)
        require(row["status"]==peer["status"]==1 and row["mail"]==peer["mail"])
    retry,again=client["notification-retry"][1:3]
    require(retry["step"]=="retry" and again["step"]=="redeliver")
    require(retry["id"]!=again["id"] and retry["argv"]==again["argv"])
    require(first["source"]==second["source"]==retry["source"]==again["source"])
    require(first["status"]==second["status"]==retry["status"]==again["status"]==1)
    require(retry["mail"]==first["mail"] and again["mail"]==[["message",*second["mail"][0][1:3]]])


def qualify(root,native,decode,required):
    reports=check(root,native,decode)
    scenarios=set(required)
    require(scenarios=={"multi-sync","watch-sync","providers","web-login","notification-retry"})
    for report in reports:
        require(set(report["cases"])==scenarios|{"multi-watch"})
    return {AUTOMATION}

def smtp(rows,native,ref,seen):
    from automation_auth import expiry_digest
    private=digest(b"Subject: Ferrylight session expired\r\n\r\nProfile 1 requires sign-in.\r\n")
    expected=fingerprint("public-mail",native["run"],native["attempt"])
    for r,step,status in zip(rows,("retry","redeliver","permanent","unknown"),(451,250,550,0),strict=True):
        ident=r["id"]
        require(re.fullmatch("[a-f0-9]{32}",ident) and ident not in seen)
        seen.add(ident)
        require(type(r["status"]) is int and type(r["signal"]) is int)
        event,=r["wire"]
        require(len(event)==6 and event[1] is True and event[2] is False and type(event[3]) is int)
        require(event[4] in ({expiry_digest()} if ref else {private,expiry_digest()}))
        require(all(re.fullmatch("[a-f0-9]{64}",x) for x in (event[4],event[5],r["out"],r["err"])))
        require(r["out"]!=EMPTY)
        require(r==dict(id=ident,source=expected,step=step,argv=["-u","owner","--auth-only",*MAIL],
                        status=1,signal=0,out=r["out"],err=r["err"],wire=[["DATA",True,False,status,event[4],event[5]]],
                        server=["validate/com","auth","PUT-code"] if ref else [["POST","validate",200]]))
