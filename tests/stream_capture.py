"""Append digests of child pipes before formatting. Never persist raw streams."""
import hashlib
import json
import os
import re
from pathlib import Path


def require(ok):
    if not ok:
        raise ValueError("invalid public observation")


def digest(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{%d}" % size, value)


def same(value, expected):
    if type(value) is not type(expected):
        return False
    if type(value) is list:
        return len(value)==len(expected) and all(same(v,w) for v,w in zip(value,expected))
    if type(value) is dict:
        return value.keys()==expected.keys() and all(same(value[k],v) for k,v in expected.items())
    return value==expected


def events(values, choices):
    require(type(values) is list and all(any(same(v,c) for c in choices) for v in values))


def fields(r, names):
    require(type(r) is dict and set(r)==set(names.split()))
    for k in r:
        if k=="id":
            require(digest(r[k],32))
        if k in ("out","err","stdout","stderr","body","binding","raw","source","stream"):
            require(digest(r[k]))
        if k in ("status","signal","sent","elapsed","size","position","peak"):
            require(type(r[k]) is int)
        if k=="port":
            require(r[k] is None or type(r[k]) is int and 1024<=r[k]<=65535)


QUERY="CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted"
PAGES=[["/pages",None],["/libraries",None],["/media","bytes=0-"]]
AUTH=["validate/com","auth","PUT-code","POST-code","trust","accountLogin/com",
      ["POST","validate",200],["POST","init",200],["POST","complete",409],["POST","accountLogin",200],
      ["PUT","securitycode",200],["POST","securitycode",200],["GET","trust",200]]
MAIL=[["auth",True],*[["received",a,b,c] for a in (True,False) for b in (True,False) for c in (True,False)]]
BASE="id status source argv "
PIPES=BASE+"out err server "


def files(r, allowed):
    for k in ("before","files"):
        require(type(r[k]) is dict and set(r[k])<=allowed and all(digest(v) for v in r[k].values()))


def option(r,name,side):
    from option_matrix import args, FLAGS, MEDIA
    require(name in FLAGS and type(side) is int and side in (0,1))
    ref="raw" in r
    extra=("raw stream" if name in ("adp-web-access","webui-api","webui-host") else "raw") if ref else (
        "browser body port clock" if name in MEDIA else "browser body port")
    fields(r,PIPES+"watch parts files mail profile peak "+extra)
    require(same(r["argv"],args(name,side)))
    events(r["parts"],[".part",".partial"])
    events(r["mail"],MAIL)
    events(r["server"],AUTH+PAGES+[["/pages/end",None],QUERY,QUERY+"/0",QUERY+"/4",
           "CPLAssetAndMasterHiddenByAssetDate","CheckIndexingState","batch","list","media",
           "modify-passet","modify-psecond","validate/cn",["POST","validate/cn",200],
           "requestPCS","requestWebAccessState","generateSessionIdToken",["POST","requestPCS",200],
           ["POST","requestWebAccessState",200],["GET","generateSessionIdToken",200]])
    w=r["watch"]
    require(w is None or type(w) is list and len(w)==5 and all(type(v) is int for v in w))
    if ref:
        require(type(r["profile"]) is list and len(r["profile"])==2 and all(type(v) is bool for v in r["profile"]))
    else:
        require(type(r["profile"]) is bool)
        events(r["browser"],[["/",200],["/",403],["/status",200]])
    if "clock" in r:
        require(type(r["clock"]) is list and all(type(v) is str and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}",v) for v in r["clock"]))
    require(type(r["files"]) is list)
    for pair in r["files"]:
        require(type(pair) is list and len(pair)==2 and digest(pair[1]))
        path=pair[0]
        require(type(path) is str and (path in ("seen","out/unmanaged","out/.icloudpd-autodelete.lock","out/.icloudpd-prune.lock")
                or re.fullmatch(r"out/(?:2023/Novemb(?:er|re)/)?(?:asset|second|café?)\.(?:JPG|original)",path)))


def fresh(r,name,side,*,bound=True):
    from option_fresh import AUTH as names, MAIL as mail, PASSWORD, treatment
    require(name in names+mail and type(side) is int and side in range(len(PASSWORD) if name=="password" else 2))
    ref="summary" in r
    extra=" summary" if ref else ""
    if name=="password" and side in (2,4) and not ref:
        extra+=" stdin"
    if name=="password" and side==2:
        extra+=" reopen"
    fields(r,PIPES+("binding " if bound else "")+"body provider ui mail guards port"+extra)
    require(same(r["argv"],treatment(name,side,ref)))
    events(r["provider"],["miss"])
    events(r["guards"],[[s,403] for s in ("foreign-host","/password","/code")])
    events(r["mail"],[[i,*e] for i in range(3) for e in MAIL+[["auth",False],["alternate"]]])
    ui=[["/password",200],["/code",200],["/api/activity",200,{"total":0,"files":[]}]]
    for path in ("/api/status","/api/activity"):
        ui.extend([[path,404,None],["POST"+path,405]])
    for state in ("need_password","need_mfa"):
        ui.append(["/api/status",200,dict(state=state,status=state,error=None,downloaded_total=0,
                   progress=dict(photos_count=0,photos_counter=0,photos_percent=0,last_message="",waiting_seconds=0))])
    events(r["ui"],ui)
    for key in ("stdin","reopen"):
        if key in r:
            item=r[key]
            fields(item,"id status out err body ui server"+(" argv" if key=="reopen" else "")+(" summary" if ref else ""))
            require(same(item["ui"],[]))
            if key=="reopen":
                require(same(item["argv"],"--auth-only --no-progress-bar --username owner --cookie-directory private --password-provider keyring".split()))
    for item in [r]+[r[k] for k in ("stdin","reopen") if k in r]:
        events(item["server"],AUTH+["init","complete","invalid-proof",["POST","complete",401]])
        if ref:
            events(item["summary"],["sending","failed","authenticated"])


def public_row(r,group,name,side):
    require(type(r) is dict and type(name) is str)
    if group=="edge":
        from edge_trials import INDEX, OLD
        require(name in (INDEX|OLD) and type(side) is int and side in (0,1))
        fields(r,PIPES+"signal before files elapsed intervals sent")
        switches=["--ignore-indexing-state"]*side if name in INDEX else ["--xmp-sidecar-only" if side else "--xmp-sidecar"]
        require(same(r["argv"],"-u alice --directory out --folder-structure none".split()+switches))
        files(r,{"asset.JPG","asset.JPG.xmp"})
        events(r["server"],PAGES+["validate","private","indexing","ready","batch","all/1","media","all/0"])
        require(type(r["intervals"]) is list and all(type(v) is int for v in r["intervals"]))
    elif group=="smtp":
        fields(r,PIPES+"step signal wire")
        require(name=="DATA" and side==r["step"] and side in ("retry","redeliver","permanent","unknown"))
        require(same(r["argv"],("-u owner --auth-only --smtp-host 127.0.0.1 --smtp-port smtp --notification-email "
                                "target@example.invalid --notification-email-from source@example.invalid").split()))
        events(r["server"],AUTH)
        require(type(r["wire"]) is list and len(r["wire"])==1)
        w=r["wire"][0]
        require(type(w) is list and len(w)==6 and same(w[:3],["DATA",True,False]) and type(w[3]) is int
                and w[3] in (451,250,550,0) and digest(w[4]) and digest(w[5]))
    elif group=="public409":
        fields(r,BASE+"before reason size position step body signal stdout stderr writes files requests trace")
        require(name==r["reason"] and name in ("retry","other","object","empty","null","cut"))
        require(side==r["step"] and side in ("first","repeat","off"))
        require(same(r["argv"],"-u alice -d out --folder-structure none".split()+["--delete-after-download"]*(side!="off")))
        keys=["asset","second","third"]
        files(r,{k+".JPG" for k in keys})
        events(r["requests"],[200,409])
        events(r["writes"],keys)
        events(r["trace"],["libraries","pages","validate/com","list","CheckIndexingState",
               "count-CPLAssetByAssetDateWithoutHiddenOrDeleted",QUERY]+[p+k for p in
               ("","media-","modify-","modify-p","conflict-","conflict-p") for k in keys])
    elif group=="option":
        option(r,name,side)
    elif group=="fresh":
        fresh(r,name,side)
    else:
        raise ValueError("unknown observation group")
    return r


def footprint(r,group,name,side):
    # Reject unexpected fields, including nested input, before encoding. Cover every accepted byte.
    row=public_row(r,group,name,side)
    return hashlib.sha256(json.dumps(row,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def observation(group,name,side,row):
    checksum=footprint(row,group,name,side)
    write("observation",[group,name,side,row["id"]],row["status"],checksum,row["source"])


def record(group,key,status,out,err):
    write(group,key,status,hashlib.sha256(out).hexdigest(),hashlib.sha256(err).hexdigest())


def write(group,key,status,out,err):
    # Kept outside the mutable comparison report and sealed separately by preview.
    if "FL_STREAMS" not in os.environ:
        return  # isolated helper runs cannot qualify without the external witness
    header=[os.environ[k] for k in ("EXPECTED_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT")]
    row=[*header,group,key,status,out,err]
    with Path(os.environ["FL_STREAMS"]).open("a") as sink:
        sink.write(json.dumps(row,separators=(",",":"))+"\n")
