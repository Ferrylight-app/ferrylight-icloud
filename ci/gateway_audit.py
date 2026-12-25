"""Public-media oracle. Compare only after verifying each protocol independently."""
import json
import re
from delivery import require
from gateway_pairs import scenarios, fixture, bind, fingerprint, digest, script_hash, PIN, network, variants, VARIANTS

EMPTY=digest(b"")
JPEG=digest(network.JPEG)
DATE="1970/01/01/"
P="out/"+DATE+"asset.JPG"
MISSING=digest(b"--auth-only, --directory, --list-libraries, or --list-albums are required for each configuration\n")
EXIF="9afb44cf0ec75311c6a2a7e1ede41f5bc39b0e4b9f572ea030983913bff5ca56"
XMP="5a512f41a40e0f5971cebde0a9c84dca407bcda4a27f95a75d2622a1f3dc96cc"
# SHA-256 of exact bytes. Both XMP formats differ in writer identity.
# Only the reference encoding can satisfy strict byte equivalence.
WRITER="40fe050ab9a4209cdd9c33db275e947e01aeec9865b4460f796fbeffecfca1f9"
METADATA={
    "leap":("8dd7bb05f7d625031d3e6cdbd57a670844c7341869cc12453b9215ed5ddb700a",
            "4689311195e6360d3093d544a789485254c1ac0501d9332f6fdad9b7847debf7",
            "5f0c4ed40ad9988cf8b56afb872cfcdedd4cd183c6b62fb57f655c1b808b350f"),
    "winter":("478113c9917b045716604afef72ad551ac4e1eda2ecb569ee708f1a6110a7cf6",
              "7be9a69bdf4d2a5156a2a324b4b222b623b41cbb6f89b4b631a7f5320e1fbf42",
              "516dcb97f584e34352157f242ca8f7b0c876bc71824f332d0abd7a0d15150281"),
}


def all_pairs(report):
    return report["cases"] | report["variants"]


def filenames(mode,active):
    if active in ("--skip-photos","--skip-videos","--skip-screenshots","--force-size","--recent",
                  "--exclude-filename","--skip-created-after","--skip-created-before","--until-found"):
        return []
    if mode=="two": return ["out/second.JPG"]
    if mode=="subset": return ([] if active else [P])+[P.replace("asset","second")]
    if mode=="live":
        prefix="out/"+("" if active=="--folder-structure" else DATE)
        still=[prefix+"asset.HEIC"]
        if active=="--skip-live-photos": return still
        motion={"--live-photo-size":"asset_HEVC-medium.MOV","--live-photo-mov-filename-policy":"asset.MOV"}
        return still+[("route/"+DATE if active=="--live-photo-directory" else prefix)+motion.get(active,"asset_HEVC.MOV")]
    if mode=="raw" and active: return [P[:-3]+"DNG"]
    path=P[:-3]+"MOV" if mode=="video" else P
    if active in ("--video-directory","--screenshot-directory"): path=path.replace("out/","route/")
    if active=="--file-match-policy": path=path.replace("asset","asset_YXNzZXQ")
    return [path]


def calls(mode,args,active,client):
    if not args: return []
    media="--directory" in args and "--only-print-filenames" not in args and active!="--xmp-sidecar-only"
    if client:
        zones=[["/libraries",None]]*(15 if mode=="indexing" else 1)
        if active in ("--list-libraries","--auth-only") or mode=="indexing" and not active: return zones
        pages=[["/pages",None]]*(1 if mode=="secondary" and not active else 2)
        return zones+pages+([["/media","bytes=0-0" if active=="--dry-run" else "bytes=0-"]] if media else [])
    if active=="--auth-only": return ["validate"]
    prefix=["validate","private"]
    if active=="--list-libraries": return prefix+["shared"]
    if active=="--library": return prefix+["shared","ready"]
    prefix+=["indexing"]*15 if mode=="indexing" else ["ready"]
    if mode=="indexing" and not active: return prefix+["private"]
    if "--list-albums" in args: return prefix+["albums"]
    if active=="--album": return prefix+["albums","batch","members/1","members/0"]
    prefix+=["batch"]
    if active=="--recent": return prefix
    prefix+=["all/2" if mode in ("subset","two") else "all/1"]
    return prefix+(["media"] if media else [])+([] if active=="--until-found" else ["all/0"])


def validate(report,client,context):
    fields={"archive","download","fetch","cloud"} if client else {"program"}
    require(set(report)==fields|{"revision","run","attempt","adapter","cases","variants","edges"})
    require(all(report[k]==v for k,v in context.items()))
    require(report["adapter"]==script_hash())
    if not client: require(report["program"]==PIN)
    else: require(all(re.fullmatch("[0-9a-f]{64}",report[k]) for k in fields))
    require(re.fullmatch("[0-9a-f]{40}",report["revision"]))
    require(all(re.fullmatch("[1-9][0-9]*",report[k]) for k in ("run","attempt")))
    ids=set()
    pairs=report["cases"]
    require(set(pairs)=={extra[0] for _,_,extra in scenarios()} and len(pairs)==31)
    require(set(report["variants"])=={m+e[0] for m,_,e in variants()} and len(report["variants"])==6)
    pairs=all_pairs(report)
    for mode,base,extra in [*scenarios(),*variants()]:
        flag=(mode if mode in VARIANTS else "")+extra[0]
        data=fixture(mode,flag)
        for side,row in zip(range(2),pairs[flag],strict=True):
            args=base+extra*side
            active=extra[0] if side else None
            argv=["-u","alice",*args]
            ident=row["id"]
            require(re.fullmatch("[0-9a-f]{32}",ident) and ident not in ids)
            ids.add(ident)
            require(type(row["status"]) is type(row["signal"]) is int)
            require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("out","err")))
            status=2 if not args else int(mode=="indexing" and not side)
            paths=[]
            before=[[name,JPEG] for name in data["initial"]]
            files=before.copy()
            err=EMPTY
            out=row["out"]
            if client and mode=="indexing": require(out!=EMPTY)
            if not args: out=MISSING
            elif "--only-print-filenames" in args:
                paths=filenames(mode,active)
                out=digest("".join(p+"\n" for p in paths).encode())
            else:
                if client and out==EMPTY:
                    if status: err=digest(b"Indexing\n")
                    require(not any(a in args for a in ("--list-albums","--list-libraries")))
                elif client and "--list-albums" in args and out in (digest(b"Albums:\n\n"),digest(b"Albums:\nTrip\n")):
                    out=digest(b"Albums:\n\n" if active=="--library" else b"Albums:\nTrip\n")
                elif client and "--list-libraries" in args and out==digest(b"PrimarySync\n"): out=digest(b"PrimarySync\n")
                else: require(out!=EMPTY)
                if "--directory" in args and not status and active!="--dry-run":
                    path="out/asset.JPG" if mode in VARIANTS else P
                    dated,xmp,writer=METADATA.get(mode,(EXIF,XMP,WRITER))
                    files=[[path,dated if active=="--set-exif-datetime" else data["media"]]]
                    if active in ("--xmp-sidecar","--xmp-sidecar-only"):
                        if active=="--xmp-sidecar-only": files=[]
                        files.append([path+".xmp",writer if client and row["files"][-1][1]==writer else xmp])
            require(row==dict(id=ident,argv=argv,input=fingerprint([data,argv]),before=before,
                              status=status,signal=0,out=out,err=err,server=calls(mode,args,active,client),
                              files=files,paths=paths,mail=[],seal=bind(report,flag,side,row)))
        left,right=pairs[flag]
        require(any(left[k]!=right[k] for k in ("status","out","files","paths","server")))
    check_edges(report["edges"],client,ids)
    return ids


def streams(source,report,options=None,policy=None,mail=None):
    rows=[]
    def add(group,key,r,out="out",err="err"):
        rows.append([report["revision"],report["run"],report["attempt"],group,key,r["status"],r[out],r[err]])
    for flag,pair in all_pairs(report).items():
        for r in pair: add("gateway",[r["id"],flag,r["input"]],r)
    import stream_capture
    for name,pair in report["edges"].items():
        for i,r in enumerate(pair):
            add("edge",[r["id"],name,i,r["source"]],r)
            rows.append([report["revision"],report["run"],report["attempt"],"observation",
                         ["edge",name,i,r["id"]],r["status"],stream_capture.footprint(r,"edge",name,i),r["source"]])
    if options:
        for group,key in (("option","cases"),("fresh","fresh")):
            for name,pair in options[key].items():
                for side,r in enumerate(pair):
                    rows.append([report["revision"],report["run"],report["attempt"],"observation",
                                 [group,name,side,r["id"]],r["status"],stream_capture.footprint(r,group,name,side),r["source"]])
        for r in options["tty"]: add("tty",[r["id"],r["argv"],r["clock"],r["progress"]],r)
        for name,r in options.get("preflight",{}).items():
            add("preflight",[r["id"],name,r["source"]],r)
        for name,pair in options["fresh"].items():
            for i,r in enumerate(pair):
                add("fresh",[r["id"],name,i,r["source"]],r)
                for key in ("stdin","reopen"):
                    if key in r: add("fresh",[r[key]["id"],key,i,r["source"]],r[key])
        for name,pair in options["cases"].items():
            for i,r in enumerate(pair): add("option",[r["id"],name,i,r["source"]],r,"raw" if "raw" in r else "out")
    if policy:
        for r in policy["edges"]:
            add("409",[r[k] for k in ("reason","size","position","step","body")]+[sorted(r["before"].items())],r,"stdout","stderr")
    for group,trials in (("public409",policy["public"] if policy else []),("smtp",mail or [])):
        for r in trials:
            key=[r["id"],r["source"],r["step"]]
            if group=="smtp":add(group,key,r)
            else:add(group,key,r,"stdout","stderr")
            rows.append([report["revision"],report["run"],report["attempt"],"observation",
                         [group,r.get("reason","DATA"),r["step"],r["id"]],r["status"],stream_capture.footprint(r,group,r.get("reason","DATA"),r["step"]),r["source"]])
    actual=[json.loads(line) for line in source.read_bytes().splitlines()]
    require(sorted(map(json.dumps,actual))==sorted(map(json.dumps,rows)))


def compare(left,right):
    gaps={}
    context={k:left[k] for k in ("revision","run","attempt","adapter")}
    require(validate(left,False,context).isdisjoint(validate(right,True,context)))
    for flag,rows in all_pairs(left).items():
        for i,(a,b) in enumerate(zip(rows,all_pairs(right)[flag],strict=True)):
            require(all(a[k]==b[k] for k in ("input","argv","before")))
            diff=[k for k in ("status","signal","out","err","paths","files","mail") if a[k]!=b[k]]
            group="gateway" if flag in left["cases"] else "metadata"
            if diff: gaps[f"{group}/{flag}/{i}"]=",".join(diff)
    for name,pair in left["edges"].items():
        for i,(a,b) in enumerate(zip(pair,right["edges"][name],strict=True)):
            require(all(a[k]==b[k] for k in ("source","argv","before")))
            diff=[k for k in ("status","signal","out","err","files") if a[k]!=b[k]]
            if len(a["intervals"])!=len(b["intervals"]): diff.append("checks")
            if diff:gaps[f"edge/{name}/{i}"]=",".join(diff)
    return gaps


def check_edges(cases,client,ids):
    from edge_trials import INDEX,OLD,setup
    require(set(cases)==set(INDEX)|set(OLD))
    for name,pair in cases.items():
        for side,row in zip(range(2),pair,strict=True):
            argv,data,before,source=setup(name,side)
            ident=row["id"]
            require(re.fullmatch("[0-9a-f]{32}",ident) and ident not in ids)
            ids.add(ident)
            require(all(type(row[k]) is int for k in ("status","signal","sent","elapsed")))
            require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("out","err")))
            cancel=name in ("cancel","invalid-cancel")
            running=name=="running"
            invalid=name=="invalid"
            xmp=name in OLD
            count=1 if cancel or xmp else INDEX[name] or 15
            require(len(row["intervals"])==count-1 and all(type(t) is int and 3999<=t<6000 for t in row["intervals"]))
            require(sum(row["intervals"])<=row["elapsed"]<=100000)
            require(300<=row["sent"]<=1500 and row["sent"]<=row["elapsed"]<=18000 if cancel else row["sent"]==0)
            code=-2 if cancel else int(invalid or running and not side)
            download=not code and not (xmp and side)
            files={"asset.JPG":data["media"]} if download else {}
            if client:
                calls=[["/libraries",None]]*count+([["/pages",None]]*2 if not code else [])
                if download:calls.append(["/media","bytes=0-"])
            else:
                pending=running or invalid or cancel
                calls=["validate","private"]+["indexing"]*(count-int(not pending))
                if not pending:calls.append("ready")
                if not code:calls+=["batch","all/1"]+["media"]*download+["all/0"]
                elif not cancel:calls.append("private")
            if xmp:
                files.update(before)
                require(row["err"]==EMPTY)
                if name in ("managed","empty"):
                    # An exact preservation is observable but remains a strict
                    # mismatch against the reference's newly written bytes.
                    if not client or row["files"]!=files:
                        files["asset.JPG.xmp"]=METADATA["winter"][1]
            require(row==dict(id=ident,source=source,argv=argv,before=before,files=files,status=code,signal=max(0,-code),
                              out=row["out"],err=row["err"],server=calls,elapsed=row["elapsed"],intervals=row["intervals"],sent=row["sent"]))
