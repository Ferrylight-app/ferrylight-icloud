"""Validate independent observations before comparing per-switch effects."""
import re
import json
from acceptance import OPTIONS, SOURCE
from delivery import require,gateway_log
from option_matrix import args, stamp, digest, FLAGS, MAIL, MEDIA, network


def check(root,native,decode):
    reports=[decode((root/("option-"+key+".json")).read_bytes()) for key in ("reference","installed")]
    require(digest((root/"download.bin").read_bytes())==native["launcher"])
    policies(decode((root/"policies.json").read_bytes()),native)
    import policy_audit
    paired=[decode((root/("policy-"+key+".json")).read_bytes()) for key in ("reference","installed")]
    policy_audit.audit(paired,native,decode((root/"policy-links.json").read_bytes()))
    import automation_audit
    automation=automation_audit.check(root,native,decode)
    import delivery
    effects=decode((root/"delivery.json").read_bytes())["effects"]
    delivery.option_effects(effects)
    import gateway_audit
    context={k:native[k] for k in ("revision","run","attempt")}
    ids=gateway_audit.validate(reports[0]["gateway"],False,context)
    other=gateway_audit.validate(effects["paired"],True,dict(context,archive=native["archive"],download=native["launcher"],
        cloud=native["program"],fetch=digest((root/"fetch.bin").read_bytes())))
    require(ids.isdisjoint(other))
    seen=ids|other
    for report in reports:
        for r in report["tty"]+list(report.get("preflight",{}).values())+sum(report["cases"].values(),[])+sum(report["fresh"].values(),[]):
            for entry in [r]+[r[k] for k in ("stdin","reopen") if k in r]:
                require(entry["id"] not in seen)
                seen.add(entry["id"])
    for role,gw,options,policy,a in zip(("reference","installed"),(reports[0]["gateway"],effects["paired"]),reports,paired,automation,strict=True):
        for row in policy["public"]+a["smtp"]:
            require(row["id"] not in seen)
            seen.add(row["id"])
        gateway_audit.streams(root/(role+"-streams.jsonl"),gw,options,policy,a["smtp"])
    import stop_audit
    stop_audit.audit(decode((root/"policy-stops.json").read_bytes()),native)
    stats=audit(reports,native,decode((root/"adp-witness.json").read_bytes()))
    require(reports[1]["reference"]==digest((root/"option-reference.json").read_bytes()))
    ids={x[0] for trials in effects["info"] for x in trials}
    require(not ids.intersection(item[0] for group in reports[0]["info"] for item in group))
    return stats,reports,paired,automation


def adp_witness(reference, native, witness):
    name = "adp-web-access"
    rows = []
    for side, row in zip(range(2), reference["cases"][name], strict=True):
        events = ["validate/com"]
        if side:
            events += ["requestWebAccessState", "generateSessionIdToken", "requestPCS"]
        require(row["server"] == events)
        rows.append(dict(id=row["id"], source=stamp(name), side=side, server=events,
                         raw=row["raw"], out=row["out"], lines=8 + side))
    target = dict(cases={name: rows}, program=SOURCE[OPTIONS],
                  **{k: native[k] for k in ("revision", "run", "attempt")})
    require(json.dumps(witness,sort_keys=True)==json.dumps(target,sort_keys=True))


def audit(reports,native,witness):
    ids=set()
    import option_contract
    reference,installed=reports
    adp_witness(reference,native,witness)
    for group,flag in zip(reference["info"],("--help","--version"),strict=True):
        other="--version" if flag=="--help" else "--help"
        for item,side in zip(group,range(3),strict=True):
            ident=item[0]
            require(re.fullmatch("[a-f0-9]{32}",ident) and ident not in ids)
            ids.add(ident)
            code,out,err,events=option_contract.expected(flag,side)
            if flag=="--version" and side==1:
                out="195ed9d7f7a446d88417071facaf96d82de0e68281c061db2e14fac9917ee580"
            require(not events and all(type(item[i]) is int for i in (2,5,6)))
            require(item[1:]==[([],[flag],[other,flag])[side],code,out,err,0,0])
    from option_matrix import INCOMPLETE
    require(set(installed["preflight"])==set(INCOMPLETE))
    for name,r in installed["preflight"].items():
        ident=r["id"]
        require(re.fullmatch("[a-f0-9]{32}",ident) and ident not in ids)
        ids.add(ident)
        require(type(r["status"]) is int and r==dict(id=ident,argv=["new-profile" if x=="alice" else x for x in args(name,0)],source=stamp(name),
                status=2,out=digest(b""),err=digest(b"Invalid direct options\n"),server=[],mail=[],files=[]))
    checkpoints(installed["checkpoints"],ids)
    require(re.fullmatch("[0-9a-f]{64}",installed["reference"]))
    for report,program in zip(reports,(SOURCE[OPTIONS],native["launcher"]),strict=True):
        terminal(report["tty"],report is reference,ids,None if report is reference else reference["tty"])
        import fresh_audit
        fresh_audit.verify(report,report is reference,ids,None if report is reference else reference)
        extra={"info","tty","gateway"} if report is reference else {"reference","checkpoints","tty","preflight"}
        require(report==dict(cases=report["cases"],program=program,fresh=report["fresh"],**{k:report[k] for k in extra},
                            **{k:native[k] for k in ("revision","run","attempt")}))
        require(set(report["cases"])==set(FLAGS))
    stats={field:[0,0] for field in ("status","out","err","files","mail")}
    for name in FLAGS:
        left,right=[r["cases"][name] for r in reports]
        require(len(left)==len(right)==2)
        for side,(a,b) in enumerate(zip(left,right,strict=True)):
            for row in (a,b):
                fields=set("watch source id argv status out err parts files mail server profile peak".split())
                if row is b and name in MEDIA:fields.add("clock")
                if row is a and name in ("adp-web-access","webui-api","webui-host"):
                    fields.add("stream")
                    require(row["stream"]==digest(json.dumps([row["id"],row["source"],row["raw"],row["out"]]).encode()))
                require(set(row)==(fields|{"raw"} if row is a else fields|{"browser","body","port"}))
                require(row["argv"]==args(name,side) and row["source"]==stamp(name))
                require(type(row["status"]) is int and type(row["peak"]) is int)
                require(row["peak"]==int(name=="threads-num"))
                require(row["id"] not in ids and re.fullmatch("[a-f0-9]{32}",row["id"]))
                ids.add(row["id"])
                require(all(re.fullmatch("[a-f0-9]{64}",row[k]) for k in ("out","err")))
                require(isinstance(row["server"],list) and len(row["server"])<=500)
                if name=="watch-with-interval" and side:
                    w=row["watch"]
                    require(isinstance(w,list) and len(w)==5 and all(type(t) is int for t in w))
                    require(w[:2]==[2,5] and 5000<=w[2]<6000 and 0<=w[3]<=6000 and w[4]==row["status"])
                    require(len(row["files"])==2 and all(path.endswith(".JPG" if row is a else (".original",".JPG")) for path,_ in row["files"]))
                else:
                    require(row["watch"] is None)
                if name not in MAIL:
                    require(not row["mail"])
                for path,value in row["files"]:
                    require(value==digest(b"ok\n" if path=="seen" else b"keep" if path=="out/unmanaged" else
                                          b"" if path.endswith(".lock") else network.JPEG))
            require(re.fullmatch("[a-f0-9]{64}",a["raw"]))
            if name in ("adp-web-access","webui-api","webui-host"):
                lines=[]
                if "--webui-api" in a["argv"]:
                    lines.append("WARNING  --webui-api has no effect: the web server only starts when 'webui' is the MFA provider or a password provider")
                lines+=["INFO     Processing user: alice","DEBUG    Authenticating...",
                        "DEBUG    Using session file <root>/.pyicloud/alice.session",
                        "DEBUG    Checking session token validity","DEBUG    Checking session token validity",
                        "DEBUG    Session token is still valid","DEBUG    Signed in to iCloud"]
                if "requestPCS" in a["server"]:
                    lines.append("DEBUG    requestPCS: status=success message=None")
                lines.append("INFO     Authentication completed successfully")
                require(a["out"]==digest(("\n".join(lines)+"\n").encode()))
            else:
                require(a["out"]==a["raw"])
            if b["browser"]:
                port=b["port"]
                require(type(port) is int and 1024<=port<=65535)
                require(b["out"]==b["body"])
            else:
                require(b["port"] is None and b["out"]==b["body"])
            require(all(type(v) is bool for row in (a,b) for event in row["mail"] for v in event[1:]))
            require((a["out"]==digest(b""))==((name=="username" and not side) or (name=="log-level" and bool(side))))
            if name not in MAIL and name!="watch-with-interval":
                require(a["err"]==digest(b""))
            require(b["profile"] is bool(side and name=="cookie-directory"))
            require(not b["parts"])
            if name in MEDIA:
                media(name,side,a,b)
            else:
                auth(name,side,a,b)
            for field in stats:
                stats[field][side]+=int(a["raw" if field=="out" else field]==b[field])
    return stats


def terminal(rows,reference,ids,peer=None):
    from datetime import datetime
    for quiet,r in zip((False,True),rows,strict=True):
        ident=r["id"]
        require(re.fullmatch("[a-f0-9]{32}",ident) and ident not in ids)
        ids.add(ident)
        require(type(r["status"]) is int and r["status"]==0 and r["progress"] is (not quiet))
        require(set(r)==set("id status progress files server argv out err clock".split()))
        require(all(re.fullmatch("[a-f0-9]{64}",r[k]) for k in ("out","err")))
        require(r["argv"]==["-u","alice","-d","out","--folder-structure","none"]+["--no-progress-bar"]*quiet)
        require(any(r["files"]==[["out/"+name+ext,digest(network.JPEG)] for name in ("asset","second")]
                    for ext in ([".JPG"] if reference else [".original",".JPG"])))
        require(type(r["clock"]) is list)
        for t in r["clock"]:
            require(type(t) is str and datetime.strptime(t,"%Y-%m-%d %H:%M:%S").isoformat(" ")==t)
        if reference:
            query="CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted"
            require(r["server"]==["validate/com","list","CheckIndexingState","batch",query,"media","media",query])
            require(r["clock"] and (r["err"]==digest(b""))==quiet and r["out"]!=digest(b""))
        else:
            require(r["server"]==[["/libraries",None],["/pages",None],["/pages",None]]+[["/media","bytes=0-"]]*2)
            other=peer[int(quiet)] if peer is not None else None
            if other and other["out"]==r["out"]:
                require(other["id"]!=r["id"] and other["clock"]==r["clock"])
                require(all(r[k]==other[k] for k in ("argv","status","err","files","progress")))
            else:
                # The installed gateway has a distinct, independently specified log contract.
                require(r["clock"]==[] if quiet else len(r["clock"])==10)
                require(r["out"]==digest(b"" if quiet else gateway_log(r["clock"],crlf=True,originals=2).encode()))
                require(r["err"]==digest(b"" if quiet else b"1 resources published\n2 resources published\n"))



def checkpoints(rows,ids):
    blob=bytes(range(256))*65
    for i,row in zip(range(4),rows,strict=True):
        ident=row["id"]
        require(re.fullmatch("[a-f0-9]{32}",ident) and ident not in ids)
        ids.add(ident)
        cut=i%2==0
        args=["-u","alice","--resume","-d","."]+["--temp-suffix",".partial"]*(i//2)
        calls=[["/libraries",None],["/pages",None],["/pages",None]]
        calls+=[["/media","bytes=0-"]]*cut+[["/media","bytes=9000-"]]*(3 if cut else 1)
        require(type(row["status"]) is int and row==dict(id=ident,argv=args,status=int(cut),calls=calls,clock=row["clock"],
                out=digest(gateway_log(row["clock"],"failed" if cut else "download").encode()),err=digest(b"Retry\n" if cut else b""),content=digest(bytes.fromhex(digest(blob[:9000]))+blob[:9000] if cut else blob),
                path=(".partial" if i>=2 else ".part") if cut else "asset.original"))


def aligned(a,b):
    # Journals are checked independently by check(). This is a whole public
    # outcome, never a choice between individual channels or file names.
    return a["raw"]==b["out"] and all(a[k]==b[k] for k in
            ("source","argv","status","err","files","mail","peak"))


def media(name,side,a,b):
    if name=="delete-list" and not side:
        from gateway_audit import MISSING
        for row in (a,b):
            require(row["argv"]==["--username","alice"] and row["status"]==2)
            require(row["out"]==MISSING and row["err"]==digest(b""))
            require(all(row[k]==[] for k in ("files","server","parts","mail")))
        require(not b["browser"] and b["body"]==MISSING)
        return
    require(not b["browser"] and b["body"]==b["out"])
    if not aligned(a,b):
        if b["server"]:
            passes=b["server"].count(["/libraries",None])
            preexisting=int(name=="auto-delete" or name.startswith("prune-orphans"))
            require(passes and b["out"]==digest(gateway_log(b["clock"],cycles=passes,originals=2,existing=preexisting).encode()))
        elif name.startswith("delete-list-") and not side:
            diagnostic=(b"Delete list has 51 entries, more than --delete-list-max 50\n" if name=="delete-list-max" else
                        b"Cannot use --delete-list: <redacted>:1: no DATE (a line without it can match another "
                        b"photo with the same name and size; add the date or use --delete-list-allow-undated)\n")
            require(b["clock"]==[] and b["out"]==digest(diagnostic))
        else: require(b["clock"]==[] and b["out"]==digest(b""))
    listing=name.startswith("delete-list")
    watching=name=="watch-with-interval" and side
    prefix="out/"
    if name=="use-os-locale":
        prefix+="2023/"+("Novembre" if side else "November")+"/"
        require(len(a["files"])==len(b["files"])==2)
    if listing and not side:
        require(a["status"]==2 and not a["server"] and not a["files"])
    elif name=="username" and not side:
        require(a["status"]==b["status"]==0 and a["profile"]==[False,False])
        require(b["err"]==digest(b"") and all(row[k]==[] for row in (a,b) for k in ("files","server","parts")))
        return
    else:
        require(a["status"]==-2 if watching else a["status"]==int(name=="delete-list-max"))
        require(a["server"][:2]==["validate/com","list"] and "CheckIndexingState" in a["server"])
        writes=[x for x in a["server"] if x.startswith("modify-")]
        expected=["modify-passet"] if listing else ["modify-passet","modify-psecond"] if name in (
            "delete-after-download","keep-icloud-recent-days") else []
        require(writes==(expected if side else []))
        if not listing:
            require("media" in a["server"])
            paths={f for f,_ in a["files"]}
            require(prefix+"second.JPG" in paths)
            first=("café" if side else "caf") if name=="keep-unicode-in-filenames" else "asset"
            require(prefix+first+".JPG" in paths)
        if name=="temp-suffix":
            require(set(a["parts"])=={".partial" if side else ".part"})
        if name=="threads-num":
            require(a["server"].count("media")==2)
        if watching:
            require(a["server"].count("CheckIndexingState")>=2)
    if name in ("keep-unicode-in-filenames","temp-suffix","threads-num","use-os-locale","username","watch-with-interval") and not (
            name=="username" and not side):
        query="CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted"
        start=["validate/com","list","CheckIndexingState","batch",query+("/4" if name=="watch-with-interval" else "")]
        end=query+("/0" if name=="watch-with-interval" else "")
        first=start+["media","media",end]
        require(a["server"][:len(first)]==first)
        rest=a["server"][len(first):]
        require((len(rest)>=6 and rest==(start+[end])*(len(rest)//6)) if watching else not rest)
        require(len(a["files"])==len(b["files"])==2)
    # For a transport implementing the same cloud operations, require the
    # complete independently observed operation sequence, including writes.
    # A gateway refusal or a matching lock file alone cannot take this path.
    if (listing or name=="prune-orphans-adopt-existing" or side and name in ("prune-orphans","auto-delete","delete-after-download","keep-icloud-recent-days")) and aligned(a,b):
        if a["server"] and b["server"]==a["server"]:
            return
        if not a["server"] and b["status"]==2:
            require(not b["server"] and not b["files"])
            return
    # This profile has no host-issued write grants. The recognized option
    # must fail before I/O. The authorized public matrix runs independently.
    if side and (listing or name in ("delete-after-download","keep-icloud-recent-days")):
        require(type(b["status"]) is int and b["status"]==1 and b["err"]==digest(b"Denied\n"))
        require(b["out"]==digest(b"") and not b["profile"] and b["peak"]==0 and b["port"] is None)
        require(all(b[k]==[] for k in ("files","server","parts","mail","clock")))
        return
    if listing:
        require(not side and b["status"]==2 and b["err"]==digest(b"") and not b["profile"])
        require(all(b[k]==[] for k in ("files","server","parts","mail","clock")))
        return
    gallery=name=="prune-orphans-adopt-existing" or side and name in ("auto-delete","prune-orphans")
    if gallery:
        lock="out/.icloudpd-"+("autodelete" if name=="auto-delete" else "prune")+".lock"
        require([lock,digest(b"")] in a["files"] and len(a["files"])==4)
        require(b["files"]==a["files"] and not b["mail"] and not b["profile"])
        require(b["status"]==0 and b["err"]==digest(b""))
        pages=[["/pages",None]]*2
        require(b["server"]==[["/libraries",None]]+pages+[["/media","bytes=0-"]]+pages)
        return
    require(b["status"]==(-2 if watching else 0) and (b["err"]==digest(b"") or aligned(a,b)))
    page=[["/libraries",None],["/pages",None],["/pages",None]]
    if name=="watch-with-interval": page[-1][0]="/pages/end"
    existing=name in ("auto-delete","prune-orphans") and not side
    reads=page+[["/media","bytes=0-"]]*(1 if existing else 2)
    require(b["server"][:len(reads)]==reads)
    if existing: require(b["files"]==a["files"])
    tail=b["server"][len(reads):]
    require((len(tail)>=3 and tail==page*(len(tail)//3)) if watching else not tail)
    if name=="keep-unicode-in-filenames":
        require(a["files"]==b["files"])
    else:
        require(any({prefix+"asset"+ext,prefix+"second"+ext}<={path for path,_ in b["files"]} for ext in (".original",".JPG")))


def auth(name,side,a,b):
    require(a["profile"]==([False,True] if side and name=="cookie-directory" else [True,False]))
    require(a["status"]==int(name in MAIL))
    require(all(type(v) is bool for v in a["profile"]))
    ref=["validate/cn" if side and name=="domain" else "validate/com"]
    actual=[["POST","validate",200]]
    approved=name=="webui-host" or name=="webui-api" and side
    browser=[["/status",200],["/",200],["/",403],["/",200]] if approved else []
    require(b["browser"]==browser and (approved or b["out"]==b["body"]))
    if name=="adp-web-access" and side:
        ref+=["requestWebAccessState","generateSessionIdToken","requestPCS"]
        actual.extend([["POST",ref[1],200],["GET",ref[2],200],["POST",ref[3],200]])
    if name.startswith("mfa-") or name in MAIL:
        ref+=["auth"]
        if not (side and name=="mfa-no-auto-push"):
            ref+=["PUT-code"]
        if name not in MAIL:
            ref+=["POST-code","trust","accountLogin/com"]
    require(a["server"]==ref)
    if "--password-provider" in b["argv"]:
        actual=[["POST","init",200],["POST","complete",409],["POST","accountLogin",200]]
        if "--mfa-provider" in b["argv"] and "--mfa-no-auto-push" not in b["argv"]:
            actual.append(["PUT","securitycode",200])
        actual.extend([["POST","securitycode",200],["GET","trust",200],["POST","accountLogin",200]])
    if name=="domain" and side:
        actual=[["POST","validate/cn",200]]
    invalid=b["status"]==2 and not side and name in ("smtp-host","smtp-port","smtp-password","smtp-username","notification-email")
    require(b["server"]==([] if invalid else actual))
    hook=name=="notification-script"
    require(a["files"]==b["files"]==([["seen",digest(b"ok\n")]] if side and hook else []))
    if name in MAIL:
        auth_flag=name in ("smtp-username","smtp-password")
        received=[] if hook or name=="notification-email" and not side else [
            ["received",not (name=="smtp-no-tls" and side),bool(auth_flag and side),bool(auth_flag or name=="notification-email-from" and side)]]
        if side and auth_flag:
            received.insert(0,["auth",True])
        require(a["err"]!=digest(b""))
        require(a["mail"]==received and b["mail"]==([] if invalid else received))
    if invalid:
        require(b["status"]==2 and b["body"]==digest(b"") and b["err"]==digest(b"Invalid direct options\n"))
        return
    if aligned(a,b) and b["body"]==a["raw"]:
        return
    expected=b'{"index":1,"ok":true}\n'
    if name in MAIL:
        expected=b'{"index":1,"ok":false}\n' if hook and not side else b'{"index":1,"ok":false,"notified":true}\n'
    quiet=side and name in ("log-level","no-progress-bar")
    require(b["status"]==int(name in MAIL) and b["body"]==digest(expected))
    require(b["err"]==digest(b"" if quiet else b"1/1 profiles checked\n"))


def policies(report,native):
    from pathlib import Path
    cases=report["cases"]
    require(report==dict(cases=cases,program=native["launcher"],**{k:native[k] for k in ("revision","run","attempt")}))
    files=sorted(map(digest,(b"untouched",network.JPEG,(Path(network.__file__).parent/"pattern.mp4").read_bytes())))
    routes=dict(v="validate",z="zone",l="lookup",m="media",c="companion",w="modify",x="zone")
    ids=set()
    expected=set()
    def verify(label,flags,code,stage,path,apply=False,trash=False):
        expected.add(label)
        require(label in cases)
        row=cases[label]
        uid=row.get("id","")
        require(re.fullmatch("[a-f0-9]{32}",uid) and uid not in ids)
        ids.add(uid)
        calls=[["GET" if k in "mc" else "POST",routes[k],503 if k=="x" else 200] for k in path]
        require(type(row["code"]) is int and type(row["writes"]) is int and row["trash"] is trash
                and row["held"] is label.endswith("-hold") and row["apply"] is apply)
        require(row==dict(id=uid,flags=flags,apply=apply,code=code,stage=stage,calls=calls,held=label.endswith("-hold"),
                          writes=int(trash),trash=trash,files=files,stderr=digest(b"")))
    prune=["--prune-orphans"]
    adopt=prune+["--prune-orphans-adopt-existing"]
    verify("unmanaged",prune,1,"plan-cleanup","v")
    verify("adopt-plan",adopt,0,"planned","vzzllmclzz")
    verify("adopt-conflict",adopt,1,"approval","vzzllmclzz",True)
    verify("adopt",adopt,0,"adopted","vzzllmclzz",True)
    verify("readopt",adopt,1,"apply-adopt","v",True)
    batch=["--delete-list","list"]
    limited=batch+["--delete-list-max","1"]
    download=["--delete-after-download"]
    for key,flags in (("undated",batch),("multiple",batch),("limit",limited)):
        verify(key,flags,2,None,"")
    verify("wrong-date",batch,1,"records/lookup","vzzl")
    verify("wrong-size",batch,1,"records/lookup","vzzl")
    verify("recent",["--keep-icloud-recent-days","20000"],1,"selection","vzz")
    verify("listed",batch,0,"planned","vzzllmcl")
    for label,flags in (("downloaded",download),("age",["--keep-icloud-recent-days","2"]),
                        ("limited",limited),("allow",batch+["--delete-list-allow-undated"])):
        read="vzzllmcl" if flags[0]=="--delete-list" else "vzzlmcl"
        verify(label,flags,0,"planned",read)
        verify(label+"-fresh",flags,0,"planned",read)
        verify(label+"-write",flags,0,"retained",read+"wzzlmcl",True,True)
    for label,stage,path in (("cut","changes/zone","vzx"),("switch","validate","v"),
                             ("ambiguous","changes/zone","vzz"),("stale","records/lookup","vzzlmcl"),
                             ("mismatch","approval","vzz")):
        verify(label,download,1,stage,path,True)
    verify("trash",batch,0,"retained","vzzllmclwzzlmcl",True,True)
    verify("repeat",batch,1,"selection","vzz",True,True)
    for label,flags in (("auto",["--auto-delete","--show-quarantine"]),("prune",prune)):
        verify(label+"-plan",flags,0,"planned","vzzlmcl",False,True)
        verify(label+"-cut",flags,1,"changes/zone","vzzlmclzx",True,True)
        verify(label+"-hold",flags,0,"quarantined","vzzlmclzz",True,True)
        verify(label+"-restore",flags+["--restore"],0,"restored-local","v",True,True)
    require(expected==set(cases))


def compare(reports,policies,automation,required):
    """Call after validating both collectors and the installed package.

    Compare effects, not upstream human logs with the installed JSON protocol.
    Additional policy/controller trials cannot erase a contradictory baseline.
    """
    from policy_pairs import AGE,NAMES
    from option_contract import INFO
    require(set(required)=={"--"+name for name in set(FLAGS)|INFO})
    reference,installed=(r["cases"] for r in reports)
    left,right=(r["cases"] for r in policies)
    upstream,actual=(r["cases"] for r in automation)
    import fresh_audit
    fresh,local=(r["fresh"] for r in reports)
    passed=set(INFO)  # all six invocations checked on each side by check()
    gaps={}
    for name in FLAGS:
        a,b=reference[name],installed[name]
        for x,y in zip(a,b,strict=True):
            require(x["source"]==y["source"] and x["argv"]==y["argv"])
        def effect(ok,reason):
            if ok:
                passed.add(name)
            else:
                gaps[name]=reason
        if name in NAMES:
            last=left[name][-1]
            commit=next(x for x in right[name] if x["step"] in ("hold","commit"))
            require(last["source"]==commit["source"] and last["status"]==commit["status"]==0)
            require(last["trashed"]==commit["trashed"])
            if name=="auto-delete":
                removed=sorted(r[2] for r in last["before"] if r not in last["after"])
                local_removed=sorted(r[2] for r in commit["before"] if r not in commit["after"])
                repeat=right[name][-1]
                require(repeat["step"]=="repeat" and repeat["before"]==repeat["after"]==commit["after"])
                require(len(removed)==2 and local_removed==removed and commit["stage"]=="deleted-local")
                effect(last["after"]==commit["after"],"local deletion manifest differs")
            elif name.startswith("prune"):
                undo=right[name][-1]
                require(undo["step"]=="undo" and undo["before"]==commit["after"] and undo["after"]==commit["before"])
                # Compare disposition and content separately. The extra JPEG
                # has the same bytes as the target, but a different identity.
                require([r[1:] for r in commit["after"] if r[0]=="held"]==
                        [r[1:] for r in last["after"] if r[0]=="held"])
                require(sorted(r[1:] for r in last["after"])==sorted(r[1:] for r in commit["after"]))
                effect(last["after"]==commit["after"],"unowned JPEG and XMP retained vs moved on adoption")
            else:
                require(last["after"]==commit["after"] and len(commit["writes"])==2)
                if name=="delete-after-download":
                    partial=next(x for x in right["partial"] if x["step"]=="partial")
                    repeat=next(x for x in right["partial"] if x["step"]=="repeat")
                    require(partial["completed"]==1 and partial["status"]==0 and partial["stage"]=="conflict" and repeat["status"]==1 and repeat["completed"]==0)
                    require(partial["writes"]==repeat["writes"]==["asset"])
                    require(all(x["after"]==partial["before"] for x in [*left["partial"],*right["partial"][-4:]]))
                    require(left["partial"][0]["trashed"]==partial["trashed"]==["passet"])
                    require(left["partial"][-1]["trashed"]==right["partial"][-1]["trashed"]==["passet","psecond"])
                    require(right["partial"][-1]["writes"]==["asset","second"])
                    effect(left["partial"][0]["status"]==partial["status"],"409 status differs")
                elif name=="keep-icloud-recent-days":
                    for case in AGE:
                        old=left[case][-1]
                        selected=next(x for x in right[case] if x["step"]=="commit")
                        keys=["asset","second"] if case in ("zero-days","spring") else ["asset"]
                        require(old["source"]==selected["source"] and old["after"]==selected["after"])
                        require(old["trashed"]==selected["trashed"]==["p"+k for k in keys] and selected["writes"]==keys)
                    effect(left["mixed"][-1]["trashed"]!=left["zero-days"][-1]["trashed"],"age selection unchanged")
                elif name in ("delete-list-allow-undated","delete-list-max"):
                    control="undated" if name.endswith("undated") else "limit"
                    effect(left[control][0]["status"]==right[control][0]["status"]==2,"missing paired refusal")
                else:
                    effect(commit["writes"]==["asset","second"],"list targets differ")
        elif name in fresh_audit.MAIL:
            # Explicit, complete TLS configurations. The earlier omission trials
            # still require refusal before login for each incomplete configuration.
            effect(all(x["status"]==y["status"]==1 and x["mail"]==y["mail"]
                       for x,y in zip(fresh[name],local[name],strict=True)) and local[name][0]["mail"]!=local[name][1]["mail"],
                   "explicit endpoint, authentication or recipient effect differs")
        elif name in MAIL:
            effect(all(x["status"]==y["status"] and x["mail"]==y["mail"] and x["files"]==y["files"]
                       for x,y in zip(a,b,strict=True)),
                   "baseline rejects incomplete local SMTP configuration before login (2 vs 1)")
        elif name in ("webui-api","webui-host","password-provider","mfa-provider"):
            # Compare the selected channel at both prompts and the actual
            # completion, including trust and account refresh, after verify().
            def outcome(row):
                return [row["status"],[v for v in row["ui"] if v[1]==200],
                        [v for v in row["argv"] if v.startswith("127.")]]
            if name in ("password-provider","mfa-provider"):
                group="providers" if name=="password-provider" else "web-login"
                require(upstream[group][1]["status"]==next(r["status"] for r in actual[group] if r["step"]=="restore")==0)
            x,y=([outcome(r) for r in trials[name]] for trials in (fresh,local))
            effect(x==y and x[0]!=x[1],"fresh profile selection or prompt differs")
        elif name=="username":
            require(fresh[name][0]["status"]==local[name][0]["status"]==0)
            require(fresh[name][1]["status"]==local[name][1]["status"]==a[1]["status"]==b[1]["status"]==0)
            expected=[[f"out/{path}",digest(network.JPEG)] for path in ("asset","second")]
            require(a[1]["files"]==[[path+".JPG",value] for path,value in expected])
            require(any(b[1]["files"]==[[path+ext,value] for path,value in expected] for ext in (".original",".JPG")))
            passed.add(name)
        elif name=="watch-with-interval":
            require(upstream["watch-sync"][0]["signal"]==actual["watch-sync"][0]["signal"]==2)
            effect(a[1]["status"]==b[1]["status"]==-2,"SIGINT differs")
        elif name in MEDIA:
            def files(row):
                return [(p.removesuffix(".original").removesuffix(".JPG"),value) for p,value in row["files"]]
            effect(all(files(x)==files(y) for x,y in zip(a,b,strict=True)),"published basename, directory or bytes differ")
        elif name=="domain":
            effect(a[0]["server"]!=a[1]["server"] and b[0]["server"]!=b[1]["server"],"domain not switched")
        elif name=="cookie-directory":
            effect(a[0]["profile"]!=a[1]["profile"] and not b[0]["profile"] and b[1]["profile"],"profile not switched")
        elif name in ("adp-web-access","mfa-no-auto-push"):
            effect(len(a[1]["server"])-len(a[0]["server"])==len(b[1]["server"])-len(b[0]["server"])!=0,"provider transition differs")
        elif name=="log-level":
            effect(a[0]["out"]!=a[1]["out"] and (b[0]["err"]!=b[1]["err"] or all(aligned(x,y) for x,y in zip(a,b,strict=True))),"error level did not suppress diagnostics")
        elif name=="no-progress-bar":
            effect(all([r["progress"] for r in rep["tty"]]==[True,False] for rep in reports),"no terminal progress contrast")
        else:
            require(name=="password")
            for rows in (fresh[name],local[name]):
                require(rows[0]["status"]!=0 and not rows[0]["server"])
                require(rows[2]["status"]==rows[2]["reopen"]["status"]==0)
                require(rows[3]["status"]==0 and rows[4]["status"]==1)
            effect([x["status"] for x in fresh[name]]==[x["status"] for x in local[name]],"credential or literal dash status differs")
    require(passed.isdisjoint(gaps) and passed|set(gaps)==set(FLAGS)|INFO)
    return passed,gaps
