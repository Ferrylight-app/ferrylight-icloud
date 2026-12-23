"""Cross-check diagnostic runs. A measured difference is never release evidence."""
import re
from acceptance import OPTIONS, SOURCE
from delivery import require
from option_matrix import args, stamp, digest, FLAGS, MAIL, MEDIA, network


def check(root,native,decode):
    reports=[decode((root/("option-"+key+".json")).read_bytes()) for key in ("reference","installed")]
    require(digest((root/"download.bin").read_bytes())==native["launcher"])
    return audit(reports,native)


def audit(reports,native):
    ids=set()
    for report,program in zip(reports,(SOURCE[OPTIONS],native["launcher"]),strict=True):
        require(report==dict(cases=report["cases"],program=program,
                            **{k:native[k] for k in ("revision","run","attempt")}))
        require(set(report["cases"])==set(FLAGS))
    stats={field:[0,0] for field in ("status","out","err","files","mail")}
    for name in FLAGS:
        left,right=[r["cases"][name] for r in reports]
        require(len(left)==len(right)==2)
        for side,(a,b) in enumerate(zip(left,right,strict=True)):
            for row in (a,b):
                fields=set("source id argv status out err parts files mail server profile peak".split())
                require(set(row)==(fields if row is a else fields|{"browser","body"}))
                require(row["argv"]==args(name,side) and row["source"]==stamp(name))
                require(type(row["status"]) is int and type(row["peak"]) is int)
                require(row["peak"]==int(name=="threads-num"))
                require(row["id"] not in ids and re.fullmatch("[a-f0-9]{32}",row["id"]))
                ids.add(row["id"])
                require(all(re.fullmatch("[a-f0-9]{64}",row[k]) for k in ("out","err")))
                require(isinstance(row["server"],list) and len(row["server"])<=500)
                if name not in MAIL:
                    require(not row["mail"])
                for path,value in row["files"]:
                    require(value==digest(b"ok\n" if path=="seen" else b"keep" if path=="out/unmanaged" else
                                          b"" if path.endswith(".lock") else network.JPEG))
            require(b["profile"] is bool(side and name=="cookie-directory"))
            require(not b["parts"])
            if name in MEDIA:
                media(name,side,a,b)
            else:
                auth(name,side,a,b)
            for field in stats:
                stats[field][side]+=int(a[field]==b[field])
    return stats


def media(name,side,a,b):
    require(not b["browser"] and b["body"]==b["out"]==digest(b""))
    listing=name.startswith("delete-list")
    watching=name=="watch-with-interval" and side
    if listing and not side:
        require(a["status"]==2 and not a["server"] and not a["files"])
    elif name=="username" and not side:
        require(not a["server"] and not a["files"])
    else:
        require(a["status"] in (-2,130) if watching else a["status"]==int(name=="delete-list-max"))
        require(a["server"][:2]==["validate/com","list"] and "CheckIndexingState" in a["server"])
        writes=[x for x in a["server"] if x.startswith("modify-")]
        expected=["modify-passet"] if listing else ["modify-passet","modify-psecond"] if name in (
            "delete-after-download","keep-icloud-recent-days") else []
        require(writes==(expected if side else []))
        if not listing:
            require("media" in a["server"])
            paths={f for f,_ in a["files"]}
            require("out/second.JPG" in paths)
            first=("café" if side else "caf") if name=="keep-unicode-in-filenames" else "asset"
            require("out/"+first+".JPG" in paths)
        if name=="temp-suffix":
            require(set(a["parts"])=={".partial" if side else ".part"})
        if name=="threads-num":
            require(a["server"].count("media")==2)
        if watching:
            require(a["server"].count("CheckIndexingState")>=2)
    if b["status"]==2:
        require(not b["server"] and b["err"]==digest(b"Invalid arguments\n"))
        require(listing or name=="prune-orphans-adopt-existing" or name=="username" and not side or
                side and name in ("auto-delete","delete-after-download","keep-icloud-recent-days",
                                   "keep-unicode-in-filenames","prune-orphans","use-os-locale"))
        require([f for f,_ in b["files"]]==(["out/asset.JPG","out/unmanaged"] if name.startswith("prune") or name=="auto-delete" else []))
        return
    if name=="prune-orphans" and not side:
        require(b["status"]==1 and b["server"]==[["/libraries",None]])
        return
    require(b["status"]==(130 if watching else 0) and b["err"]==digest(b""))
    page=[["/libraries",None],["/pages",None],["/pages",None]]
    reads=page+[["/media","bytes=0-"]]*2
    require(b["server"][:5]==reads)
    tail=b["server"][5:]
    require((len(tail)>=3 and tail==page*(len(tail)//3)) if watching else not tail)
    require({"out/asset.original","out/second.original"}<={path for path,_ in b["files"]})


def auth(name,side,a,b):
    require(a["profile"]==([False,True] if side and name=="cookie-directory" else [True,False]))
    require(a["status"]==int(name in MAIL))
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
    if "--password-provider" in b["argv"] or "--password" in b["argv"]:
        actual=[["POST","init",200],["POST","complete",409],["POST","accountLogin",200]]
        if "--mfa-provider" in b["argv"] and "--mfa-no-auto-push" not in b["argv"]:
            actual.append(["PUT","securitycode",200])
        actual.extend([["POST","securitycode",200],["GET","trust",200],["POST","accountLogin",200]])
    invalid=name=="domain" and side or not side and name in ("smtp-host","smtp-port","smtp-password","smtp-username","notification-email")
    require(b["server"]==([] if invalid else actual))
    hook=name=="notification-script"
    require(a["files"]==b["files"]==([["seen",digest(b"ok\n")]] if side and hook else []))
    if name in MAIL:
        auth_flag=name in ("smtp-username","smtp-password")
        received=[] if hook or name=="notification-email" and not side else [
            ["received",not (name=="smtp-no-tls" and side),bool(auth_flag and side),bool(auth_flag or name=="notification-email-from" and side)]]
        if side and auth_flag:
            received.insert(0,["auth",True])
        require(a["mail"]==received and b["mail"]==([] if invalid else received))
    if invalid:
        require(b["status"]==2 and b["body"]==digest(b"") and b["err"]==digest(b"Invalid direct options\n"))
        return
    expected=b'{"index":1,"ok":true}\n'
    if name in MAIL:
        expected=b'{"index":1,"ok":false}\n' if hook and not side else b'{"index":1,"ok":false,"notified":true}\n'
    quiet=side and name in ("log-level","no-progress-bar")
    require(b["status"]==int(name in MAIL) and b["body"]==digest(expected))
    require(b["err"]==digest(b"" if quiet else b"1/1 profiles checked\n"))
