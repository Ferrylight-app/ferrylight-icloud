"""Diagnostic Direct/upstream comparisons, separate from gateway delivery credit."""
import re
import json
from acceptance import OPTIONS, SOURCE
from delivery import require
from policy_pairs import snapshot, AGE, CASES, CLEAN, EXTRA, EXISTING, MEDIA, MOVIE, digest, flags, source


def tree(files, held=()):
    return sorted(["held" if k in held else "visible",k,digest(b)] for k,b in files.items())


def initial(name):
    files={"keep.txt":b"untouched"}
    if name in (CLEAN[2],"adoption-off"):
        files.update(EXISTING)
    if len(files)>1 or EXTRA.get(name,name).startswith("delete-list"):
        files.update({k+".JPG":v for k,v in MEDIA.items()})
    return files


def upstream(name,steps):
    shared=name in (*CLEAN[1:],"adoption-off")
    existing=name in (CLEAN[2],"adoption-off")
    files=initial(name)
    held=set()
    count=5 if name==CLEAN[0] else 3 if existing or name=="partial" else 3 if shared else 1
    require(len(steps)==count)
    visible="ByAssetDateWithoutHiddenOrDeleted"
    hidden="HiddenByAssetDate"
    deleted="DeletedByExpungedDate"
    def query(kind):
        return "CPLAssetAndMaster"+kind
    def total(kind):
        return "count-CPLAsset"+kind
    v,h,d=map(query,(visible,hidden,deleted))
    cv,ch,cd=map(total,(visible,hidden,deleted))
    for n,x in enumerate(steps):
        if existing and n==2:
            files["new.JPG"]=MEDIA["second"]
        require(x["before"]==tree(files,held))
        args=["-u","alice"]+(["--library","SharedSync-one"] if shared else [])
        events=["validate/com","list"]+["list"]*shared+["CheckIndexingState"]
        reject=name in ("limit","undated")
        listed=EXTRA.get(name,name).startswith("delete-list")
        resume=name=="partial" and n==2
        if not (listed or resume):
            args+=["-d","out","--folder-structure","none"]
        args+=flags("delete-list" if resume else name)
        if existing and n==0:
            args+=["--dry-run"]
        require(x["argv"]==args and x["status"]==(2 if reject else 0))
        absent=shared and n>=1+int(existing)
        require(x["absent"]==["passet"]*absent)
        trash=[]
        if reject:
            events=[]
        elif name=="prune-orphans" and n==1:
            events+=["incomplete-"+cv,v,v,v,v]
        elif shared or name==CLEAN[0]:
            events+=[cv,v]
            if not n and not existing:
                events+=["asset"]+["motion"]*(not shared)+["second"]
                files.update({k+".JPG":b for k,b in MEDIA.items()})
                if not shared:
                    files["asset.MOV"]=MOVIE
            events+=[v,cv,ch,v,v,h,cv,ch]
            if not shared and n:
                trash=["passet"]*(n!=2)
                events+=[cd,d]+[d]*len(trash)+[cd]
                if n==4:
                    del files["asset.JPG"],files["asset.MOV"]
            if name==CLEAN[2] and n:
                held.update(EXISTING)
            if absent and name!="adoption-off":
                held.add("asset.JPG")
        elif listed or resume:
            events+=[v,v]
            if not name.endswith("undated"):
                events+=[cv,v,v]+[v,v]*(not resume)
            events+=["modify-passet"]*(not resume)+["modify-psecond"]
            trash=["passet","psecond"]
        else:
            events+=[cv,v]
            if n==0:
                files.update({k+".JPG":b for k,b in MEDIA.items()})
                events+=["asset","modify-passet","second","conflict-psecond" if name=="partial" else "modify-psecond"]
            if name in AGE and name not in ("zero-days","spring"):
                require(events.pop()=="modify-psecond")
            events.append(v)
            trash=["passet"]+["psecond"]*(name!="partial" and (name not in AGE or name in ("zero-days","spring")))
        require(x["server"]==events and x["trashed"]==trash and x["after"]==tree(files,held))


def direct(name,rows,links):
    files=initial(name)
    shared=name in (*CLEAN[1:],"adoption-off")
    held=set()
    gone=False
    trash=[]
    writes=[]
    i=0
    plans={}
    def step(label,stage,events,keys,opts=(),code=0,done=None):
        nonlocal i
        require(i<len(rows))
        x=rows[i]
        i+=1
        require((x["step"],x["status"],x["stage"],x["completed"])==(label,code,stage,done))
        require(type(x["completed"]) is type(done))
        if done is not None:
            require(0<=done<=len(keys) and done==len(x["writes"])-len(writes))
            expected=dict(ok=code==0 and stage!="conflict",stage=stage,completed=done,total=len(keys))
            if stage in ("inspect","conflict"):
                expected["unconfirmed"]=len(keys)-expected["completed"]
        elif code==2:
            expected={}
        else:
            expected=dict(authenticated=True,codeAccepted=False,ok=code==0,stage=stage)
            if stage=="download":
                expected["bytes"]=len(MEDIA[keys[0]])+(len(MOVIE) if "m" in events else 0)
            if (stage in ("adopted","baseline","retained") or label=="change-sidecar" or label.startswith("inspect-")
                    or stage in ("planned","quarantined","deleted-local") and not shared):
                expected["paired"]=name==CLEAN[0] and keys[0]=="asset"
        if label=="reversible":
            expected["quarantine"]=dict(files=[dict(name=k,bytes=len(files[k])) for k in ("asset.JPG","asset.JPG.mov")],
                                        bytes=len(MEDIA["asset"])+len(MOVIE),restoreFlag="--restore")
        scope=tuple(keys)
        if stage=="planned":
            expected["confirmation"]="<protected>"
            plans[scope]=[x["id"],x["out"]]
        projection=(json.dumps(expected,separators=(",",":"),sort_keys=done is None)+"\n").encode() if expected else b""
        require(x["projection"]==digest(projection))
        if stage!="planned":
            require(x["out"]==digest(projection))
        consumes=label in ("hold","undo","expired","returned","stale","changed","alias","cut","partial","commit","resume","repeat","change-sidecar","cross-mode") or label.startswith("own-")
        if label=="cut" and name in CLEAN:
            consumes=False
        require(x["used"]==(plans[scope][1] if consumes else None))
        if consumes:
            require(links.pop(x["id"],None)==plans[scope])
        require(all(type(call[2]) is int for call in x["server"]))
        require(x["items"]==list(keys) and x["options"]==list(opts) and x["err"]==digest(b""))
        require((x["out"]==digest(b""))==(code==2))
        require(x["before"]==tree(files,held))
        names=dict(v="validate",L="list",z="zone",l="lookup",w="modify",a="asset",m="motion",s="second",C="zone",X="modify")
        trace=[["GET" if c in "ams" else "POST",names[c],{"C":503,"X":409}.get(c,200)] for c in events]
        require(x["server"]==trace)
        if label.startswith("download-"):
            k=keys[0]
            files[k+".JPG"]=MEDIA[k]
            if "m" in events:
                files["asset.JPG.mov"]=MOVIE
        if label=="own-asset" and name==CLEAN[2]:
            held.update(EXISTING)
        if label=="hold" and name==CLEAN[0]:
            del files["asset.JPG"],files["asset.JPG.mov"]
        elif label=="hold":
            held.update(k for k in files if k.startswith("asset."))
        if label=="undo":
            held.discard("asset.JPG")
        if label in ("partial","commit","resume"):
            writes.extend(list(keys)[:events.count("w")])
            trash[:]=["p"+k for k in writes]
        require(x["after"]==tree(files,held) and x["writes"]==writes)
        require(x["absent"]==["passet"]*gone and x["trashed"]==trash)
    opts=flags(name)
    if name in AGE:
        opts+=["--as-of",str(snapshot(name)["clock"])]
    one=["asset"]
    prefix="vL" if shared else "v"
    if name in ("limit","undated"):
        step(name,None,"",MEDIA,opts,2)
    elif name=="adoption-off":
        step("unmanaged","libraries",prefix,one,opts,1)
        files["new.JPG"]=MEDIA["second"]
        gone=True
        step("again","libraries",prefix,one,opts,1)
    else:
        listed=name.startswith("delete-list")
        for k in MEDIA:
            resource=k[0]+("m" if name==CLEAN[0] and k=="asset" else "")
            if listed or name==CLEAN[2]:
                for action,stage in (("inspect-","planned"),("own-","adopted")):
                    extra="l" if name==CLEAN[2] and k=="asset" else ""
                    route=prefix+"zzll"+extra+resource+"lzz"+extra
                    if extra and action=="own-":
                        files["extra.JPG.xmp"]=b"changed"
                        step("change-sidecar","approval",route,[k],flags(CLEAN[2]),1)
                        files.update(EXISTING)
                    step(action+k,stage,route,[k],flags(CLEAN[2]))
            else:
                step("download-"+k,"download",prefix+"l"+resource,[k])
                if name in CLEAN:
                    step("baseline-"+k,"baseline",prefix+"zzl"+resource+"l",[k])
        if name in AGE and name not in ("zero-days","spring"):
            step("batch","preflight","vzzlalvzz",MEDIA,opts,1,0)
            step("recent","selection","vzz",["second"],opts,1)
            step("preview","planned","vzzlal",one,opts)
            if name=="edge":
                step("expired","approval","vzz",one,opts[:-1]+[str(snapshot(name)["clock"]+1)],1)
            step("commit","retained","vzzlalwzzlal",one,opts)
        elif name in CLEAN:
            if shared:
                if name==CLEAN[2]:
                    files["new.JPG"]=MEDIA["second"]
                gone=True
                opts=flags(CLEAN[1])
                step("owner","libraries",prefix,one,opts,1)
                for label in ("empty","hidden"):
                    step(label,"selection",prefix+"zz",one,opts,1)
            else:
                trash.append("passet")
                step("not-trash","records/lookup","vzzl",one,opts,1)
                step("first","planned","vzzlaml",one,opts)
                trash.clear()
                step("returned","selection","vzz",one,opts,1)
                trash.append("passet")
                step("stale","approval","vzz",one,opts,1)
            step("cut","changes/zone",prefix+"zC",one,opts,1)
            scan=prefix+"zz"+("" if shared else "laml")
            if not shared:
                step("reversible","planned",scan,one,opts+["--show-quarantine"])
                step("cross-mode","approval","vzz",one,opts,1)
            step("preview","planned",scan,one,opts)
            if shared:
                step("hold","quarantined",scan+"zz",one,opts)
                step("undo","restored-local",prefix,one,opts+["--restore"])
            else:
                step("hold","deleted-local",scan+"zz",one,opts)
                step("repeat","quarantine","v",one,opts,1)
        else:
            a,b=["vzzl"+"l"*listed+k+"l" for k in "as"]
            step("preview","planned",a+b,MEDIA,opts,0,0)
            apply=a+b+a+"wzzlal"+b
            if name=="partial":
                files["second.JPG"]=MEDIA["asset"]
                step("changed","preflight",a+"v",MEDIA,opts,1,0)
                files["second.JPG"]=MEDIA["second"]
                step("alias","preflight","vzz",MEDIA,opts,1,0)
                step("cut","preflight","vzC",MEDIA,opts,1,0)
                step("wrong-proof","approval",a+b,MEDIA,opts,1,0)
                step("partial","conflict",apply+"X",MEDIA,opts,0,1)
            else:
                step("commit","retained",apply+"wzzlsl",MEDIA,opts,0,2)
            step("repeat","preflight","vlzzlalvlzzlsl" if name in ("delete-after-download","partial") else "vzz",MEDIA,opts,1,0)
            if name=="partial":
                step("replan","planned","vzzllsl",["second"],flags("delete-list"))
                step("resume","retained","vzzllslwzzlsl",["second"],flags("delete-list"))
    require(len(rows)==i)


def audit(reports,native,witness):
    require(witness==dict(cases=witness["cases"],program=native["launcher"],**{k:native[k] for k in ("revision","run","attempt")}))
    links=witness["cases"].copy()
    clocks={}
    for name in AGE:
        rows=reports[0]["cases"].get(name,[])
        require(len(rows)==1)
        dates=rows[0].get("dates")
        require(isinstance(dates,dict) and type(dates.get("clock")) is int)
        expected=snapshot(name)
        from datetime import datetime
        from zoneinfo import ZoneInfo
        zone=ZoneInfo(expected["zone"])
        current=datetime.fromtimestamp(expected["clock"],zone)
        eligible=[k for k in MEDIA if expected[k] and (current-datetime.fromtimestamp(expected[k],zone)).days>=int(flags(name)[1])]
        require(eligible==(["asset","second"] if name in ("zero-days","spring") else ["asset"]))
        require(json.dumps(dates,sort_keys=True)==json.dumps(expected,sort_keys=True))
        clocks[name]=dates
    seen=set()
    for report,program,test in zip(reports,(SOURCE[OPTIONS],native["launcher"]),(upstream,direct),strict=True):
        import e750
        e750.edges(report.get("edges",[]),test is direct)
        e750.public(report["public"],test is direct,seen)
        if test is upstream:
            require(report["edges"]==[{k:v for k,v in row.items() if k not in ("id","trace","source","argv")}
                                     for row in report["public"] if row["step"]!="off"])
        require(report==dict(public=report["public"],edges=report["edges"],cases=report["cases"],program=program,**{k:native[k] for k in ("revision","run","attempt")}))
        require(set(report["cases"])==set(CASES))
        for name,rows in report["cases"].items():
            for x in rows:
                stamp=clocks.get(name)
                require(x.get("dates")==stamp)
                require(type(x["status"]) is int and x["source"]==source(name,stamp))
                require(x["id"] not in seen and re.fullmatch("[0-9a-f]{32}",x["id"]))
                seen.add(x["id"])
                require(all(re.fullmatch("[0-9a-f]{64}",x[k]) for k in ("out","err")))
            if test is direct:
                direct(name,rows,links)
            else:
                upstream(name,rows)
    require(not links)
