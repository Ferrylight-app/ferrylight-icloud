"""Validate the new-profile and complete SMTP contrasts independently of the ordinary defaults."""
import json
import re
from delivery import require
from option_fresh import AUTH,MAIL,PASSWORD,binding,input_digest,treatment
from option_matrix import digest


def ui_events(reference,name,side):
    if name not in ("webui-api","webui-host","mfa-provider"):
        return []
    result=[]
    api=name=="webui-api" and side
    for field,state in (("password","need_password"),("code","need_mfa")):
        data=dict(state=state,status=state,error=None,downloaded_total=0,
                  progress=dict(photos_count=0,photos_counter=0,photos_percent=0,last_message="",waiting_seconds=0))
        for path,body in (("status",data),("activity",{"total":0,"files":[]})):
            result.append(["/api/"+path,200 if api else 404,body if api else None])
        result.extend([["POST/api/"+path,405] for path in ("status","activity")])
        result.append(["/"+field,200])
        if name=="mfa-provider" and not side:
            break
    return result


def guard_events(name,side):
    if name not in ("webui-api","webui-host","mfa-provider"):
        return []
    stages=["password"] if name=="mfa-provider" and not side else ["password","code"]
    return [event for stage in stages for event in (["foreign-host",403],["/"+stage,403])]


def verify(report,reference,ids,peer=None):
    results=report["fresh"]
    require(set(results)==set(AUTH+MAIL))
    for name,rows in results.items():
        require(len(rows)==(len(PASSWORD) if name=="password" else 2))
        for side,r in enumerate(rows):
            fields=set("source id status argv binding out err provider ui mail server guards port body".split())
            public=peer["fresh"][name][side] if peer else None
            if name=="password" and side in (2,4) and not reference:
                fields.add("stdin")
                item=r["stdin"]
                ident=item["id"]
                require(ident not in ids and re.fullmatch("[a-f0-9]{32}",ident))
                ids.add(ident)
                raw=digest(b'{"index":1,"ok":true}\n' if side==2 else b'{"index":1,"ok":false}\n')
                require(type(item["status"]) is int and item==dict(id=ident,server=r["server"],out=raw,
                        body=raw,err=digest(b""),ui=[],status=int(side==4)))
            if name=="password" and side==2:
                fields.add("reopen")
                check=r["reopen"]
                ident=check["id"]
                require(ident not in ids and re.fullmatch("[a-f0-9]{32}",ident))
                ids.add(ident)
                expected=dict(id=ident,status=0,ui=[],err=digest(b""),
                              argv=["--auth-only","--no-progress-bar","--username","owner","--cookie-directory","private","--password-provider","keyring"],
                              server=[["POST","validate",200]],out=digest(b'{"index":1,"ok":true}\n'))
                if reference:
                    require(re.fullmatch("[a-f0-9]{64}",check["out"]) and check["out"]!=digest(b""))
                    expected.update(summary=["authenticated"],server=["validate/com"],out=check["out"])
                elif public and check["out"]==public["reopen"]["out"] and check["err"]==public["reopen"]["err"]:
                    expected.update(out=check["out"],err=check["err"])
                expected["body"]=expected["out"]
                require(json.dumps(check,sort_keys=True)==json.dumps(expected,sort_keys=True))
            require(set(r)==(fields|{"summary"} if reference else fields))
            require(r["source"]==input_digest(name,side))
            require(r["binding"]==binding(report,name,side,r))
            require(r["id"] not in ids and re.fullmatch("[a-f0-9]{32}",r["id"]))
            ids.add(r["id"])
            require(r["argv"]==treatment(name,side,reference))
            require(type(r["status"]) is int and all(re.fullmatch("[a-f0-9]{64}",r[k]) for k in ("out","err")))
            ui=ui_events(reference,name,side)
            require(r["guards"]==([] if reference else guard_events(name,side)))
            if ui and not reference:
                require(type(r["port"]) is int and 1024<=r["port"]<=65535)
            else:
                require(r["port"] is None and r["out"]==r["body"])
            provider=[]
            mail=[]
            summary=[]
            status=0
            server=[]
            result=dict(index=1,ok=True)
            if name in MAIL:
                status=1
                server=["validate/com","auth","PUT-code"] if reference else [["POST","validate",200]]
                index={"smtp-port":1,"smtp-host":2}.get(name,0) if side else 0
                accepted=bool(side or name not in ("smtp-password","smtp-username"))
                mail=[[index,"auth",accepted]]
                summary=["sending"]
                result=dict(index=1,ok=False,notified=accepted)
                if accepted:
                    mail.append([index,"received",True,True,True])
                    if name=="notification-email" and side:
                        mail.append([index,"alternate"])
                else:
                    summary.append("failed")
            elif not side and name in ("username","password"):
                status=1 if name=="password" else 0
                if status: result["ok"]=False
            elif name=="password" and side in (1,4):
                status=1
                result["ok"]=False
                server=["init","complete","invalid-proof"] if reference else [["POST","init",200],["POST","complete",401]]
            elif name=="password-provider" and not side:
                status=1
                result["ok"]=False
                if reference: provider=["miss"]
            elif reference:
                if name in ("password-provider","username"): provider=["miss","miss"]
                summary=["authenticated"]
                server=["init","complete","accountLogin/com"]
                if not ui or name=="mfa-provider" and not side: server.append("auth")
                server+=["PUT-code","POST-code","trust","accountLogin/com"]
            else:
                server=[["POST","init",200],["POST","complete",409],["POST","accountLogin",200]]
                if name!="password" or side in (2,3): server.append(["PUT","securitycode",200])
                server+=[["POST","securitycode",200],["GET","trust",200],["POST","accountLogin",200]]
            require(status==r["status"] and provider==r["provider"])
            for key,expected in (("ui",ui),("mail",mail),("server",server)):
                require(json.dumps(r[key],sort_keys=True)==json.dumps(expected,sort_keys=True))
            if reference:
                require(r["summary"]==summary)
                require((r["out"]==digest(b""))==(name=="username" and not side))
                require((r["err"]!=digest(b""))==(name in MAIL or name in ("username","password-provider") and bool(side)
                        or name=="password" and side in (2,4)))
            elif public and all(r[k]==public[k] for k in ("source","argv","status","out","err","mail","ui")):
                require(r["body"]==public["body"])
            else:
                body=b"" if status==2 or name=="username" and not side else (json.dumps(result,separators=(",",":"))+"\n").encode()
                require(r["body"]==digest(body) and r["out"]==r["body"] and r["err"]==digest(b"Invalid direct options\n" if status==2 else b""))
