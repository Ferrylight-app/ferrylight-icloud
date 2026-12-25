"""Stateful loopback service. The database survives individual CLI processes."""
from pathlib import Path
import mobile_positive as pairs
import base64
import hashlib
import json
import os
import subprocess
import sys
import threading

db = {}
feed = []
feed_origin = 0
slots = {}
replays = {}
duplicates = 0
fault = ""
commits = 0
participants = ["guest"]
blocked, resume = threading.Event(), threading.Event()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def row(key, record_type="CPLAsset", tag="v1", **fields):
    return dict(recordName=key, recordType=record_type, recordChangeTag=tag, fields=fields)


def inventory(data,zone):
    reply=dict(zoneID=zone,owner="alice",syncToken="inv",moreComing=False)
    phase=data["phase"]
    if phase=="checkpoint":
        assert data["syncToken"]=="inv"
        return dict(reply,records=[] if fault!="bad-checkpoint" else [row("new")])
    if phase=="publication":
        matches=[parts[0] for _,parts,done in slots.values() if done and digest(parts[0])==data["digest"]]
        body,=matches
        asset=row("up",capture=1700000000,location=True,kind="image",size=len(body),digest=digest(body))
        if fault=="wrong-body":
            asset["fields"]["size"]+=1
        return dict(reply,records=[asset],syncToken="uploaded")
    if phase=="removal":
        assert data["syncToken"]=="uploaded"
        return dict(reply,records=[dict(recordName="other" if fault=="wrong-removal" else "up",deleted=True)],syncToken="removed")
    if "scope" not in data:
        rows=[row("master","CPLMaster"),row("album","CPLAlbum",albumType=dict(value=1)),
              row("first",masterRef=dict(value=dict(recordName="master")),assetDate=dict(value=1700000000000))]
        if fault=="duplicate-record":
            rows+=rows[:1]
        if fault=="partial-feed":
            reply["moreComing"]=True
        if fault=="empty-feed":
            rows=[]
        return dict(reply,records=rows)
    assert data["scope"] in ("visible","hidden","deleted")
    asset=row("first",kind="image",date=1700000000000,size=9,heic=False,live=False)
    if fault=="alternate-feed":
        asset["fields"].update(kind="video",live=True)
    if fault=="split-index":
        reply["syncToken"]="drift"
    if fault=="marker-cycle" or not data["marker"]:
        return dict(reply,records=[] if fault=="empty-feed" else [asset],continuationMarker="end")
    assert data["marker"]=="end"
    return dict(reply,records=[])


def answer(op, data, zone):
    global commits, fault, duplicates
    assert data["zoneID"] == zone
    reply = dict(zoneID=zone, owner="alice")
    if fault=="foreign":
        reply["owner"]="bob"
    if op=="records/lookup":
        reply["records"]=[db.get(k, row(k,"Absent","absent")) for k in data["keys"]]
        reply["syncToken"]=str(feed_origin+len(feed))
    elif op=="records/modify":
        assert data["atomic"] is True
        change, = data["operations"]
        after=change["record"]
        key=after["recordName"]
        current=db.get(key,row(key,"Absent","absent"))
        assert change["operationType"]==("create" if current["recordType"]=="Absent" else "update")
        if fault=="race":
            db[key]=row(key,"CPLAlbum","raced",name="A",members=["other"])
            feed.append(db[key])
            return dict(serverErrorCode="CONFLICT")
        if fault=="deny" or current["recordChangeTag"]!=after["recordChangeTag"]:
            return dict(serverErrorCode="DENIED")
        if fault=="partial":
            return dict(reply,records=[])
        db[key]=dict(after,recordChangeTag=f"rev{len(feed)+1}")
        feed.append(db[key])
        if fault=="lost":
            return None
        reply["records"]=[db[key]]
    elif op=="changes/zone":
        token=data["syncToken"]
        if not token.isdecimal() or not feed_origin<=int(token)<=feed_origin+len(feed):
            return reply
        start=int(token)-feed_origin
        reply.update(records=feed[start:] if fault!="lag" else [],syncToken=str(feed_origin+len(feed)),moreComing=False)
    elif op=="account/status":
        reply.update(capacity=99 if fault=="region-mismatch" and "scope" in data else 100,used=101 if fault=="quota" else 42 if fault=="paired" else 60,participants=participants)
    elif op=="records/query":
        if fault=="interrupt" and data.get("phase")=="committed":
            blocked.set()
            resume.wait(12)
            return None
        reply.update(records=list(db.values()),complete=fault!="incomplete",count=len(db),syncToken=str(feed_origin+len(feed)))
    elif op=="artwork/read":
        assert data["key"]=="crop"
        if fault=="denied":
            return dict(serverErrorCode="PERMISSION_DENIED")
        if fault=="expired":
            return dict(serverErrorCode="NOT_FOUND")
        reply.update(key="crop",body=base64.b64encode(b"bad" if fault=="corrupt" else b"art").decode())
    elif op.startswith("assets/"):
        key=data["key"]
        if op=="assets/reserve":
            if fault=="quota":
                return dict(serverErrorCode="QUOTA_EXCEEDED")
            manifest=data["manifest"]
            assert manifest["account"]=="alice" and manifest["zone"]=="PrimarySync"
            slots.setdefault(key,(manifest,[bytearray() for _ in manifest["parts"]],False))
        manifest,parts,done=slots[key]
        reply.update(key=key,manifest=manifest,complete=done)
        if op=="assets/reserve":
            if fault=="duplicate-check" and done:
                fault="duplicate-missing"
            elif fault=="duplicate-missing" and done:
                reply["complete"]=False
            reply["offsets"]=[len(p) for p in parts] if fault!="range" else [99999999,0]
            if done and data.get("duplicateOnly"):
                replays[key]=[bytearray() for _ in parts]
        elif op=="assets/append" and data.get("duplicateOnly"):
            index=data["index"]
            buf=replays[key][index]
            assert done and data["offset"]==len(buf)
            buf.extend(base64.b64decode(data["bytes"],validate=True))
            assert buf==parts[index][:len(buf)]
            reply.update(index=index,offset=len(buf),duplicateOnly=True)
            if fault=="duplicate-offset":
                reply["offset"]+=1
        elif op=="assets/commit" and data.get("duplicateOnly"):
            assert done and replays.pop(key)==parts
            duplicates+=1
            reply["duplicate"]=fault!="duplicate-denied"
            if fault=="duplicate-lost":
                return None
        elif op=="assets/append":
            index=data["index"]
            assert not done and data["offset"]==len(parts[index])
            if fault=="expired":
                return dict(serverErrorCode="NOT_FOUND")
            parts[index].extend(base64.b64decode(data["bytes"],validate=True))
            if fault=="chunk":
                return None
            reply.update(index=index,offset=len(parts[index]))
        elif op=="assets/commit":
            assert not done
            assert manifest["parts"]==[[len(p),list(hashlib.sha256(p).digest())] for p in parts]
            slots[key]=(manifest,parts,True)
            commits+=1
            reply["complete"]=True
            if fault=="lost":
                return None
        else:
            assert op=="assets/lookup"
        if fault=="bad-proof":
            reply["manifest"]=dict(manifest,account="bob")
    else:
        raise AssertionError(op)
    return reply


def exercise(root, owner, canary, calls):
    import media_wire
    global fault, feed_origin
    cmd=[sys.argv[1],"-u",owner,"--test-ca",str(root/"ca"),"--test-operation"]
    def run(op,code=0,problem="",directory=None,**kw):
        global fault
        fault=problem
        args=cmd+([] if directory is None else ["--directory",str(directory)])
        p=subprocess.run(args,input=json.dumps(dict(op=op,**kw)),text=True,timeout=20,capture_output=True)
        assert p.returncode==code and canary not in p.stdout+p.stderr,(op,problem,p.returncode,p.stderr)
        if op in ("account","people"):
            name="storage" if op=="account" else "people"
            alias=subprocess.run([cmd[0],name,*cmd[1:-1]],stdin=subprocess.DEVNULL,text=True,timeout=20,capture_output=True)
            assert (alias.stdout,alias.stderr,alias.returncode)==(p.stdout,p.stderr,p.returncode)
            probe=subprocess.run([cmd[0],"live-check","--"+name,*cmd[1:-1]],stdin=subprocess.DEVNULL,text=True,timeout=20,capture_output=True)
            assert (probe.stdout,probe.stderr,probe.returncode)==(p.stdout,p.stderr,p.returncode)
            probe=subprocess.run([cmd[0],"--mobile","live-check","--"+name,*cmd[1:-1]],stdin=subprocess.DEVNULL,text=True,timeout=20,capture_output=True)
            assert (probe.stderr,probe.returncode)==(p.stderr,p.returncode)
            if code:
                assert not probe.stdout
            elif op=="people":
                assert json.loads(probe.stdout)["groups"]==json.loads(p.stdout)
            else:
                account=json.loads(p.stdout)
                count=len(account.pop("participants"))
                assert json.loads(probe.stdout)==dict(account,members=count,regionsChecked=2,overQuota=account["used"]>account["capacity"])
        if code:
            assert not p.stdout
            return
        return json.loads(p.stdout)
    assert subprocess.run([sys.argv[1],"-u",owner,"--test-operation"],capture_output=True,timeout=5).returncode==2
    def positional(name, body, code, directory=None):
        args=[cmd[0],name,"--confirm-write",*cmd[1:-1]]
        if directory is not None:
            args.extend(["--directory",str(directory)])
        p=subprocess.run(args,input=json.dumps(body),text=True,timeout=20,capture_output=True)
        assert p.returncode==code and canary not in p.stdout+p.stderr
        if not code:
            return json.loads(p.stdout)
        assert not p.stdout
    for name in ("upload","edit"):
        assert subprocess.run([cmd[0],name,*cmd[1:-1]],stdin=subprocess.DEVNULL,capture_output=True,timeout=5).returncode==2
    positional("edit",dict(op="account"),1)
    assert run("account")==dict(used=60,capacity=100,available=40,participants=["guest"])
    if pairs.active():
        fault="paired"
        participants.clear()
        calls.clear()
        proc,context=pairs.run("storage",cmd[0],["live-check","--storage"],cmd[1:-1])
        assert json.loads(proc.stdout)==dict(used=42,capacity=100,available=58,members=0,overQuota=False,regionsChecked=2)
        pairs.record(proc,context,restore=pairs.restored(calls))
    participants[:]=["new"]
    assert run("account")["participants"]==["new"]
    participants.append("new")
    run("account",1)
    participants.pop()
    run("account",1,"foreign")
    assert run("account",problem="quota")["available"]==0
    print("PASS HTTPS owner, changing participants and storage quota")
    db["a"]=row("a",hidden=False,deleted=False)
    db["other"]=row("other",hidden=False,deleted=False)
    def edit(key,action,problem="",code=0,**kw):
        return run("edit",code,problem,key=key,action=action,tag=db[key]["recordChangeTag"] if key in db else "absent",confirm=key,**kw)
    edit("f","folder",name="Folder")
    def mobile(*args,code=0,body=b"",confirm=True):
        prefix=[cmd[0],"--mobile",*args]
        if confirm:
            prefix.append("--confirm-write")
        proc=subprocess.run(prefix+cmd[1:-1],input=body,capture_output=True,timeout=15)
        assert proc.returncode==code and canary.encode() not in proc.stdout+proc.stderr,(code,proc.returncode,proc.stderr)
        if code:
            assert not proc.stdout and proc.stderr
            return
        assert not proc.stderr
        return json.loads(proc.stdout)
    for fault in ("duplicate-record","partial-feed","split-index","marker-cycle","bad-checkpoint"):
        mobile("live-check","--people",confirm=False,code=1)
    fault="empty-feed"
    empty=mobile("live-check","--people",confirm=False)["inventory"]
    assert empty["assets"]==empty["indexed"]==0 and not empty["albums"]
    fault="alternate-feed"
    alternate=mobile("live-check","--people",confirm=False)["inventory"]
    assert alternate["videos"]==alternate["live"]==1 and not alternate["images"]
    fault="region-mismatch"
    mobile("live-check","--storage",confirm=False,code=1)
    fault=""
    create=["live-check","--album-create","f","new"]
    mobile(*create,confirm=False,code=2)
    retry=["live-check","--album-create","f","Prior"]
    mobile(*retry,"unknown",code=1)
    mobile(*retry,"0",confirm=False,code=2)
    start=str(feed_origin+len(feed))
    edit("previous","create",name="Prior",parent="f")
    total=len(feed)
    assert mobile(*retry,start)==dict(album="previous",changed=False) and len(feed)==total
    edit("ambiguous","create",name="Prior",parent="f")
    mobile(*retry,start,code=1)
    assert len(feed)==total+1
    edit("previous","drop")
    edit("ambiguous","drop")
    # "since" is a change cursor, including when its text looks like an epoch.
    # A match before the cursor is excluded, a later match is reused.
    old_db,old_feed=db.copy(),feed.copy()
    try:
        feed.clear()
        feed_origin=1699999999
        title="Second visit"
        edit("first-match","create",name=title,parent="f")
        edit("last-match","create",name=title,parent="f")
        command=["live-check","--album-create","f",title]
        mobile(*command,"1699999998",code=1)
        mobile(*command,"1699999999",code=1)
        assert mobile(*command,"1700000000")==dict(album="last-match",changed=False)
        assert len(feed)==2
        mobile(*command,"1700000002",code=1)
        assert len(feed)==2
        created=mobile(*command,"1700000001")
        assert created["changed"] and db[created["album"]]["fields"]==dict(name=title,parent="f",members=[])
        assert mobile(*command,"1700000001")==dict(album=created["album"],changed=False)
        assert len(feed)==3
    finally:
        feed_origin=0
        db.clear()
        db.update(old_db)
        feed[:]=old_feed
    if pairs.active():
        old_db,old_feed=db.copy(),feed.copy()
        try:
            for case,args in [
                ("album-create",["--album-create","folder","Summer"]),
                ("since",["--album-create","folder","Summer","1700000000"]),
                ("album-add",["--album-add","album","first","second"]),
            ]:
                db.clear()
                feed.clear()
                feed_origin=1700000000 if case=="since" else 0
                db["folder"]=row("folder","CPLFolder",name="Folder")
                db["album"]=row("album","CPLAlbum",name="Other",members=[])
                for item in ("first","second"):
                    db[item]=row(item,hidden=False,deleted=False)
                calls.clear()
                proc,context=pairs.run(case,cmd[0],["live-check",*args,"--confirm-write"],cmd[1:-1])
                assert len(feed)==1
                if case=="album-add":
                    assert json.loads(proc.stdout)==dict(added=2,requested=2,state="confirmed")
                    assert db["album"]["fields"]["members"]==["first","second"]
                else:
                    expected=digest(json.dumps([owner,"folder","Summer"],separators=(",",":")).encode())
                    assert json.loads(proc.stdout)==dict(album=expected,changed=True)
                    assert db[expected]["fields"]==dict(name="Summer",parent="folder",members=[])
                    if case=="since":
                        assert any(op.endswith("changes/zone") and req["syncToken"]==args[-1] for op,req in calls)
                pairs.record(proc,context,restore=pairs.restored(calls),modify=len(feed))
                if case=="album-add":
                    assert mobile("live-check",*args,"first")==dict(added=0,requested=2,state="unchanged") and len(feed)==1
        finally:
            feed_origin=0
            feed[:]=old_feed
            db.clear()
            db.update(old_db)
    fault="lost"
    album=mobile(*create)
    key=album["album"]
    fault=""
    assert album["changed"] and mobile(*create)==dict(album=key,changed=False)
    add=["live-check","--album-add",key,"a"]
    before=len(feed)
    mobile(*add,"missing",code=1)
    mobile(*add,"a",confirm=False,code=2)
    assert len(feed)==before and db[key]["fields"]["members"]==[]
    assert mobile(*add,"a","other")==dict(added=2,requested=2,state="confirmed")
    assert mobile(*add,"other")==dict(added=0,requested=2,state="unchanged")
    assert db[key]["fields"]["members"]==["a","other"] and len(feed)==before+1
    edit(key,"drop")
    edit("album","create",name="A",parent="f")
    assert edit("album","create",name="A",parent="f")=="unchanged"
    edit("album","add","",1,member="missing")
    edit("f","drop","",1)
    edit("invalid","create","",1,name="Missing",parent="missing")
    edit("album","add","race",1,member="a")
    assert db["album"]["fields"]["members"]==["other"]
    edit("album","add","lost",member="a")
    assert db["album"]["fields"]["members"]==["other","a"]
    before=len(feed)
    edit("album","add",member="a")
    assert len(feed)==before
    edit("album","remove",member="a")
    edit("album","rename","partial",1,name="no")
    assert db["album"]["fields"]["name"]=="A"
    edit("album","rename",name="B")
    edit("album","drop")
    edit("f","drop")
    print("PASS HTTPS album lifecycle, competing membership, partial acknowledgement and lost write")
    for action in ("hide","unhide","trash","restore","trash","expunge"):
        edit("a",action,"deny",1)
        edit("a",action,"lost")
        n=len(feed)
        edit("a",action)
        assert len(feed)==n
    edit("a","restore","",1)
    edit("other","hide","lag",1)
    assert db["other"]["fields"]["hidden"]
    run("edit",1,key="other",confirm="different",action="unhide",tag=db["other"]["recordChangeTag"])
    run("edit",1,key="other",confirm="other",action="unhide",tag="old")
    positional("edit",dict(key="other",confirm="different",action="unhide",tag=db["other"]["recordChangeTag"]),1)
    print("PASS HTTPS scoped visibility, trash, restore and expunge with lost acknowledgements")
    db["visible"]=row("visible",hidden=False,deleted=False)
    for k in ("person","pet","memory"):
        db[k]=row(k,"CPLGroup",kind=k,members=["visible","other","a","missing"],cover="visible",
                  crop="crop",sha256=digest(b"art"),title=k.title())
    result=run("people")
    if pairs.active():
        calls.clear()
        proc,context=pairs.run("people",cmd[0],["live-check","--people"],cmd[1:-1])
        assert json.loads(proc.stdout)["groups"]==result
        assert json.loads(proc.stdout)["inventory"]["assets"]==1
        pairs.record(proc,context,restore=pairs.restored(calls))
    assert result==[dict(id=k,kind=k,title=k.title(),art="YXJ0",members=["visible"]) for k in ("memory","person","pet")]
    assert all(p["members"]==["visible"] and p["art"]=="YXJ0" for p in result)
    db["pet"]["fields"]["cover"]="missing"
    assert next(p for p in run("people") if p["kind"]=="pet")["art"] is None
    for problem in ("denied","expired","corrupt","incomplete"):
        run("people",1,problem)
    print("PASS HTTPS people, pets, memories and missing, expired or forbidden artwork")
    folder=root/"incoming"
    folder.mkdir(mode=0o700)
    original=os.urandom(135001)
    (folder/"photo").write_bytes(original)
    (folder/"video").write_bytes(b"movie")
    (folder/"escape").symlink_to(root/"key")
    for names in (["escape"],["../key"],["photo","photo"]):
        run("upload",1,directory=folder,names=names)
    def upload(problem="",code=0):
        return run("upload",code,problem,folder,names=["photo","video"])
    for problem in ("quota","expired","range","chunk"):
        upload(problem,1)
    assert 0<len(next(iter(slots.values()))[1][0])<len(original)
    assert upload("lost")=="Reconciled"
    assert upload()=="Duplicate"
    upload("bad-proof",1)
    assert commits==1 and next(iter(slots.values()))[1]==[original,b"movie"]
    assert run("upload",directory=folder,names=["video"])=="Uploaded"
    assert positional("upload",dict(names=["video"]),0,folder)=="Duplicate"
    positional("upload",dict(op="edit",names=["video"]),1,folder)
    body=json.dumps(dict(names=["video"])).encode()
    count=commits
    assert mobile("live-check","--write",str(folder),body=body)=="Duplicate"
    for problem in ("duplicate-offset","duplicate-denied","duplicate-lost"):
        fault=problem
        calls.clear()
        mobile("live-check","--write",str(folder),body=body,code=1)
        assert commits==count
        assert sum(op.endswith("assets/commit") for op,_ in calls)==int(problem!="duplicate-offset")
    fault="duplicate-check"
    calls.clear()
    mobile("live-check","--write",str(folder),body=body,code=1)
    assert [op for op,_ in calls if "assets/" in op]==["private/assets/reserve"]*2
    fault=""
    replays.clear()
    assert commits==count
    summary=mobile("contract-check","--session",owner,"--upload",str(folder),body=body)
    assert summary["status"]=="ok" and commits==count and "validate HTTP 200" in summary["shape"]
    mobile("contract-check","--session","bob","--upload",str(folder),body=body,code=2)
    assert (folder/"photo").read_bytes()==original and (folder/"video").read_bytes()==b"movie"
    media_wire.requests.clear()
    media_wire.lookups.clear()
    if pairs.active():
        from video_fixture import sample
        for key,name,args in [
            ("write","ferrylight-live-a.jpg",["live-check","--write"]),
            ("contract-upload","one.jpg",["contract-check","--session",owner,"--upload"]),
            ("large-video","sample.mp4",["contract-check","--session",owner,"--upload"]),
        ]:
            media=root/key
            media.mkdir(mode=0o700)
            stream=sample() if key=="large-video" else b"synthetic"
            (media/name).write_bytes(stream)
            if key=="write":
                (media/"capture-epoch").write_text("1700000000")
            slots.clear()
            before=commits
            prior_duplicates=duplicates
            calls.clear()
            proc,context=pairs.run(key,cmd[0],[*args,str(media),"--confirm-write"],cmd[1:-1],
                                   json.dumps(dict(names=[name])).encode())
            info=json.loads(proc.stdout)
            if key=="write":
                assert info["receipt"]=="Uploaded" and info["duplicate"] is True
                assert info["event"]==dict(capture=1700000000,digest=digest(stream),size=len(stream),kind="image",location=True,deleted=True)
                assert [v.get("scope") for _,v in calls if v.get("scope")]==["visible"]*2+["hidden"]*2+["deleted"]*2
                assert [v.get("phase") for _,v in calls if v.get("phase") in ("publication","removal")]==["publication","removal"]
            else:
                assert info==summary
            assert commits==before+1
            received=next(iter(slots.values()))[1]
            assert len(slots)==1 and received==[stream] and (media/name).read_bytes()==stream
            probes=2 if key=="write" else 1
            assert media_wire.requests==[(0,len(media_wire.SMALL)-1)]*probes
            reservations=[d for op,d in calls if op.endswith("assets/reserve")]
            assert len(reservations)==probes
            assert all(r["manifest"]==reservations[0]["manifest"] for r in reservations)
            assert duplicates-prior_duplicates==probes-1
            submissions=[d for op,d in calls if op.endswith("assets/commit")]
            assert len(submissions)==probes
            assert [d.get("duplicateOnly",False) for d in submissions]==[False]+[True]*(probes-1)
            assert commits-before==1 and not replays
            pairs.record(proc,context,restore=pairs.restored(calls),upload=len(submissions),
                         media=len(media_wire.requests),content=digest(received[0]) if key=="large-video" else None)
            if key=="write":
                for fault in ("wrong-removal","wrong-body"):
                    mobile(*args,str(media),body=json.dumps(dict(names=[name])).encode(),code=1)
                    assert commits==before+1 and (media/name).read_bytes()==stream
                fault=""
            media_wire.requests.clear()
            media_wire.lookups.clear()
    print("PASS mobile profile reads, atomic membership, lost album reply and upload replay")
    print("PASS HTTPS paired upload, resumed chunks, quota, lost commit and duplicate suppression")


def retention(download, select, root, port, owner, canary, content):
    global fault
    folder=root/"backup"
    folder.mkdir(mode=0o700)
    def fetch(version):
        select("media-ok")
        download("--media-origin",f"https://localhost:{port}","--media-ip","127.0.0.1",
                 "--directory",str(folder),"--download","pair","--size",version)
        select("operations")
    fetch("original")
    cmd=[sys.argv[1],"-u",owner,"--test-ca",str(root/"ca"),"--test-operation","--directory",str(folder)]
    def execute(body,problem="",code=0):
        global fault
        fault=problem
        proc=subprocess.run(cmd,input=json.dumps(body),capture_output=True,timeout=12,text=True)
        assert proc.returncode==code and canary not in proc.stdout+proc.stderr,(problem,proc.stderr)
        if code:
            assert not proc.stdout
            return
        return json.loads(proc.stdout)
    files={"original":"pair.HEIC","live-original":"pair.MOV","thumb":"pair-thumb.HEIC"}
    db.clear()
    def photo(key,name,date):
        return row(key,hidden=False,deleted=False,owners=1,date=date,name=name,live=True,
                   files={k:dict(name=n,digest=digest(content),size=len(content)) for k,n in files.items()})
    db.update(pair=photo("pair","pair.HEIC",100),near=photo("near","pair.HEIC.bak",100),
              recent=photo("recent","recent",200),unknown=photo("unknown","unknown",None))
    plan=dict(op="retention",before=200,names=["pair.HEIC","recent","unknown"],limit=1)
    target=folder/"pair.HEIC"
    assert execute(plan)["ids"]==[]
    fetch("live-original")
    assert execute(plan)["ids"]==[]
    fetch("thumb")
    def cli(*flags,code=0):
        backend=["clients/retention.py","--client",sys.argv[1]]
        if os.getenv("FL_OPTION_LOG"):
            backend=["clients/downloader.py",str(Path(sys.argv[1]).resolve().parent),"retention"]
        result=subprocess.run([sys.executable,"-I",*backend,*cmd[1:5], "--directory",str(folder),*flags],
                              capture_output=True,timeout=12,stdin=subprocess.DEVNULL)
        assert result.returncode==code and canary.encode() not in result.stdout+result.stderr,(flags,result.returncode)
        if code:
            assert not result.stdout
            return
        from option_runs import observed
        assert not result.stderr
        observed(flags)
        return json.loads(result.stdout)
    items=root/"list.tsv"
    flags=["--delete-list",str(items),"--delete-list-max","1"]
    for bad in ["pair.HEIC\t2", "pair.HEIC\t2\t100", "pair.HEIC\t2\t2024-01-01",
                "pair.HEIC\t2\tNaN", "pair.HEIC\t2\t1100000000\nother\t3\t1200000000"]:
        items.write_text(bad)
        cli(*flags,"--dry-run",code=2)
    items.write_text(f"pair.HEIC\t{len(content)}")
    assert cli(*flags,"--delete-list-allow-undated","--dry-run")["ids"]==["pair"]
    cli(*flags,"--delete-list-allow-undated","--auto-delete","--dry-run",code=2)
    cli(*flags,"--delete-list-allow-undated",code=2)
    db["pair"]["fields"]["date"]=1700000000000
    def pairs(deleted):
        if os.environ.get("COMPARE_REFERENCE")!="1":
            return
        from storage_pairs import retention as compare_retention
        saved=dict(db)
        db.clear()
        db["pair"]=saved["pair"]
        original=json.dumps(db)
        try:
            db["pair"]["fields"]["date"]=1700000000000
            compare_retention(cmd,folder,content,items,deleted)
            assert db["pair"]["fields"]["deleted"] is deleted
        finally:
            db.update(saved)
            db["pair"]=json.loads(original)["pair"]
    pairs(False)
    for offset,expected in [(120,["pair"]),(-120,["pair"]),(121,[]),(-121,[])]:
        items.write_text(f"# exact\npair.HEIC\t{len(content)}\t{1700000000+offset}\n")
        assert cli(*flags,"--dry-run")["ids"]==expected
    items.write_text(f"pair.HEIC\t{len(content)}\t2023-11-14T22:13:20Z")
    preview=cli(*flags,"--dry-run")
    assert preview["ids"]==["pair"]
    items.write_text(f"pair.HEIC\t{len(content)+1}\t1700000000")
    assert cli(*flags,"--dry-run")["ids"]==[]
    cli(*flags,"--confirm-write",preview["confirm"],code=1)
    assert not db["pair"]["fields"]["deleted"]
    db["pair"]["fields"]["date"]=100
    for mode in [["--keep-icloud-recent-days","1"],["--delete-after-download"]]:
        assert cli(*mode,"--dry-run","--downloaded-name","pair.HEIC")["ids"]==["pair"]
    assert execute(dict(plan,names=["PAIR.heic"]))["ids"]==[]
    execute(dict(plan,names=["pair.HEIC"]*2),code=1)
    execute(dict(plan,limit=0),code=1)
    execute(plan,"incomplete",1)
    db["near"]["fields"]["name"]="pair.HEIC"
    execute(plan,code=1)
    db["near"]["fields"]["name"]="pair.HEIC.bak"
    review=execute(plan)
    assert review["ids"]==["pair"] and not db["pair"]["fields"]["deleted"]
    commit=dict(plan,confirm=review["confirm"])
    db["pair"]["recordChangeTag"]="changed"
    execute(commit,code=1)
    db["pair"]["recordChangeTag"]="v1"
    target.write_bytes(b"damage")
    execute(commit,code=1)
    target.write_bytes(content)
    execute(commit,"deny",1)
    assert execute(commit,"lost")==review
    execute(commit,code=1)
    assert [k for k,v in db.items() if v["fields"]["deleted"]]==review["ids"]
    print("PASS HTTPS retention, exact delete list, complete copies and stale approval")
    clean=dict(op="cleanup",key="pair",name="pair.HEIC",confirm="pair",restore=False)
    execute(clean,"incomplete",1)
    execute(clean,"foreign",1)
    hard=root/"hard"
    os.link(target,hard)
    execute(clean,code=1)
    hard.unlink()
    target.unlink()
    target.symlink_to(root/"key")
    execute(clean,code=1)
    target.unlink()
    target.write_bytes(content)
    assert not list(folder.glob("*.hold"))
    fault="interrupt"
    resume.clear()
    blocked.clear()
    proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        proc.stdin.write(json.dumps(clean))
        proc.stdin.close()
        assert blocked.wait(10)
    finally:
        proc.kill()
        proc.wait(timeout=5)
        resume.set()
    hold,=folder.glob("*.hold")
    assert hold.read_bytes()==content and not target.exists()
    assert execute(clean)=="quarantined"
    restore=dict(clean,restore=True)
    db["pair"]["fields"]["owners"]=2
    execute(restore,code=1)
    db["pair"]["fields"]["owners"]=1
    target.write_bytes(b"unrelated")
    execute(restore,code=1)
    assert target.read_bytes()==b"unrelated" and hold.read_bytes()==content
    target.unlink()
    assert execute(restore)=="restored" and execute(restore)=="restored"
    assert target.read_bytes()==content and not hold.exists()
    assert (folder/"pair.MOV").read_bytes()==content
    local=["--auto-delete","--asset-id","pair","--downloaded-name","pair.HEIC"]
    assert cli(*local,"--dry-run")=="would quarantine"
    assert target.read_bytes()==content and not hold.exists()
    execute(dict(clean,preview=True),code=1)
    pairs(True)
    cli(*local,"--confirm-write","other",code=1)
    assert cli(*local,"--confirm-write","pair")=="quarantined" and not target.exists()
    assert cli(*local,"--confirm-write","pair","--restore")=="restored" and target.read_bytes()==content
    print("PASS bounded TSV date, size, limit, changed confirmation and local restoration")
    print("PASS HTTPS cleanup, interrupted quarantine, ownership changes and no-clobber recovery")
