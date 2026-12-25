"""Network boundary and observations for installed Direct policy commands."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import re
import subprocess
import tempfile

from policy_pairs import snapshot, AGE, MEDIA, MOVIE, EXISTING, DATE, CLEAN, CASES, EXTRA, manifest, flags, listing, source, digest, bound


class Approvals:
    """Observe the plan pipe and the live launcher while its request is blocked on our TLS peer."""
    def __init__(self):
        self.raw={}
        self.links={}
        self.pending=None

    def request(self):
        if self.pending is None:
            return
        case,child,keys=self.pending
        args=Path(f"/proc/{child.pid}/cmdline").read_bytes().split(b"\0")
        assert b"--direct-policy" in args and args.count(b"--confirm-write")==1
        approval=args[args.index(b"--confirm-write")+1]
        assert [args[i+1] for i,x in enumerate(args) if x==b"--downloaded-name"]==[(k+".JPG").encode() for k in keys]
        plan,raw=self.raw[keys]
        assert json.loads(raw)["confirmation"].encode()==approval
        self.links[case]=[plan,digest(raw)]
        self.pending=None


class Library:
    def __init__(self,name,owner):
        self.shared=name.startswith("prune") or name=="adoption-off"
        self.dates=None
        self.live=name=="auto-delete"
        self.absent=False
        self.zone=dict(zoneName="PrimarySync",zoneType="REGULAR_CUSTOM_ZONE")
        if self.shared:
            self.zone.update(zoneName="SharedSync-one",ownerRecordName=owner)
        self.media=MEDIA
        self.ids={k:(secrets.token_hex(16),secrets.token_hex(16)) for k in MEDIA}
        self.trash=set()
        self.attempts=[]
        self.writes=[]
        self.tags={k:secrets.token_hex(16) for k in MEDIA}

    def cloud(self,peer,path,data,entry,mode,cdn,flow):
        assert ("/shared/" in path)==self.shared
        if path.endswith("/zones/list"):
            assert self.shared
            z=dict(self.zone,ownerRecordName="another") if mode=="policy-pair-owner" else self.zone
            return peer.send(200,dict(zones=[dict(zoneID=z)]))
        records={}
        photos=[]
        for k,(asset,master) in self.ids.items():
            photo=entry(asset,"CPLAsset",masterRef=dict(recordName=master),isHidden=0,isDeleted=int(k in self.trash),
                        isExpunged=0,assetDate=((self.dates[k] or 0) if self.dates else DATE)*1000)
            if self.dates and self.dates[k] is None: del photo["fields"]["assetDate"]
            photo.update(zoneID=self.zone,recordChangeTag=self.tags[k])
            photos.append(photo)
            records[asset]=photo
            original=entry(master,"CPLMaster",isExpunged=0,isDeleted=0,filenameEnc=k+".JPG",
                           resOriginalRes=dict(size=len(self.media[k]),downloadURL=f"https://{cdn}/{k}?sig={flow}"))
            original["fields"]["filenameEnc"]["type"]="STRING"
            if self.live and k=="asset":
                original["fields"]["resOriginalVidComplRes"]=dict(value=dict(size=len(MOVIE),downloadURL=f"https://{cdn}/motion?sig={flow}"))
            original["zoneID"]=self.zone
            records[master]=original
        if path.endswith("/changes/zone"):
            z,=data["zones"]
            assert z["zoneID"]==self.zone and z["desiredRecordTypes"]==["CPLAsset"] and not z["reverse"]
            second="syncToken" in z
            if second:
                assert z["syncToken"]=="page"
                if mode=="policy-pair-cut":
                    return peer.send(503)
            rows=photos[1:] if second else photos[:1]
            if self.absent and not second:
                if mode=="policy-pair-hidden":
                    photos[0]["fields"]["isHidden"]["value"]=1
                else:
                    rows=[]
            if mode=="policy-pair-empty": rows=[]
            if second and mode=="policy-pair-alias":
                rows.append(dict(photos[0],recordName="another"))
            return peer.send(200,dict(zones=[dict(zoneID=self.zone,records=rows,moreComing=not second,
                                                  syncToken="end" if second else "page")]))
        assert data["zoneID"]==self.zone
        if path.endswith("/lookup"):
            if mode=="policy-pair-not-trash": photos[0]["fields"]["isDeleted"]["value"]=0
            return peer.send(200,dict(records=[records[x["recordName"]] for x in data["records"]]))
        assert path.endswith("/modify") and not self.shared and data["atomic"]
        op,=data["operations"]
        record=op["record"]
        key,=[k for k,(a,_) in self.ids.items() if a==record["recordName"]]
        assert op["operationType"]=="update" and record["fields"]=={"isDeleted":{"value":1}}
        assert key not in self.trash and record["recordChangeTag"]==self.tags[key]
        self.attempts.append(key)
        if mode=="policy-pair-denied":
            return peer.send(403)
        if mode=="policy-pair-lost-active":
            return peer.send(200,dict(records=[]))
        if mode=="policy-pair-partial" and key==getattr(self,"conflict_id","second"):
            return peer.send(409,getattr(self,"conflict_body",dict(serverErrorCode="TRY_AGAIN_LATER",reason="retry")))
        self.tags[key]=secrets.token_hex(16)
        self.trash.add(key)
        self.writes.append(key)
        return peer.send(200,dict(records=[dict(records[record["recordName"]],recordChangeTag=self.tags[key],
                                                   fields={"isDeleted":{"value":1}})]))


def collect(exe,ca,port,profile,root,start,trace,confidential,server,owner):
    # All cases share one real profile. Keep the prior receipt files alive
    # until its last check, so a new mirror cannot recycle their inodes.
    with ExitStack() as mirrors:
        return collect_cases(exe,ca,port,profile,root,start,trace,confidential,server,owner,mirrors)


def collect_cases(exe,ca,port,profile,root,start,trace,confidential,server,owner,mirrors):
    binary=exe.with_name("ferrylight-download")
    endpoint=["direct","--local-ca",str(ca),"--port",str(port)]
    results={}
    stops={}
    witness=server.approvals=Approvals()
    @contextmanager
    def mirror():
        work=mirrors.enter_context(tempfile.TemporaryDirectory(dir=root))
        yield work
        assert witness.pending is None
    for name in CASES:
        witness.raw.clear()
        flag=EXTRA.get(name,name)
        with mirror() as work:
            folder=Path(work)
            outside=folder.parent/"extra.JPG"
            outside.write_bytes(MEDIA["second"])
            (folder/"keep.txt").write_bytes(b"untouched")
            server.pair=lib=Library(name,owner)
            if name in AGE:
                ref=Path(os.environ["FL_INSTALLED_OPTIONS"]).with_name("policy-reference.json")
                lib.dates=json.loads(ref.read_bytes())["cases"][name][0]["dates"]
                assert lib.dates==snapshot(name)
            adopt=name.endswith("adopt-existing")
            listing_case=flag.startswith("delete-list")
            if adopt or name=="adoption-off":
                for k,raw in EXISTING.items():
                    (folder/k).write_bytes(raw)
                    (folder/k).chmod(0o600)
            if adopt or listing_case or name=="adoption-off":
                for k,raw in MEDIA.items():
                    (folder/(k+".JPG")).write_bytes(raw)
                    (folder/(k+".JPG")).chmod(0o600)
            listing_file=Path(root)/"list"
            listing_file.write_text(listing(name))
            results[name]=steps=[]
            base=[binary,*endpoint,"-u",profile,"-d",str(folder)]
            zone=[lib.zone["zoneName"]]
            if lib.shared:
                base.extend(["--library",zone[0],"--shared-owner",owner])
                zone.extend(["--shared-owner",owner])
            # Reconstruct a plan independently from the approval consumed by
            # the next operation. The approval itself never leaves this process.
            def encode(reply):
                sort="completed" not in reply
                return (json.dumps(reply,separators=(",",":"),sort_keys=sort)+"\n").encode() if reply else b""
            plans={}
            def run(label,argv,status=0,mode="policy-pair",keys=(),options=()):
                case=start(mode)
                before=manifest(folder)
                prior=len(lib.writes)
                env=dict(os.environ,PATH="/nonexistent")
                if lib.dates:
                    env["TZ"]=lib.dates["zone"]
                with subprocess.Popen(argv,cwd=folder,env=env,stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE,stdin=subprocess.DEVNULL) as child:
                    if "--confirm-write" in argv and label!="wrong-proof":
                        witness.pending=(case,child,tuple(keys))
                    try:
                        raw,err=child.communicate(timeout=45)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        raise RuntimeError("Policy command timed out") from None
                    assert witness.pending is None
                    if raw and json.loads(raw).get("stage")=="planned":
                        witness.raw[tuple(keys)]=(case,raw)
                    p=subprocess.CompletedProcess([],child.returncode,raw,err)
                confidential(p.stdout+p.stderr)
                reply=json.loads(p.stdout) if p.stdout else {}
                stage=reply.get("stage")
                if len(keys)>1 and status!=2:
                    completed=reply["completed"]
                    assert type(completed) is int and completed==len(lib.writes)-prior
                    assert type(reply["total"]) is int and reply["total"]==len(keys)
                    expected=dict(ok=status==0 and stage!="conflict",stage=stage,completed=completed,total=len(keys))
                    if stage in ("inspect","conflict"):
                        expected["unconfirmed"]=len(keys)-expected["completed"]
                    if stage=="planned":
                        expected["confirmation"]=reply["confirmation"]
                    assert p.stdout==(json.dumps(expected,separators=(",",":"))+"\n").encode()
                assert p.stdout==encode(reply)
                projection=dict(reply)
                if stage=="planned":
                    token=projection["confirmation"]
                    assert re.fullmatch("[a-f0-9]{64}",token)
                    projection["confirmation"]="<protected>"
                    plans[tuple(keys)]=projection
                used=None
                if "--confirm-write" in argv and label!="wrong-proof":
                    approval=argv[argv.index("--confirm-write")+1]
                    claimed=dict(plans[tuple(keys)],confirmation=approval)
                    used=digest(encode(claimed))
                assert not p.stderr and p.returncode==status,(name,label,stage,p.returncode,trace())
                assert (reply.get("ok") is (status==0 and stage!="conflict")) if status!=2 else not reply
                assert outside.read_bytes()==MEDIA["second"]
                after=manifest(folder)
                steps.append(dict(id=case,source=source(name,lib.dates),step=label,items=list(keys),options=list(options),status=p.returncode,
                                  stage=stage,completed=reply.get("completed"),out=digest(p.stdout),err=digest(p.stderr),
                                  projection=digest(encode(projection)),used=used,
                                  before=before,after=after,server=trace(),trashed=sorted("p"+k for k in lib.trash),
                                  absent=["passet"] if lib.absent else [],writes=lib.writes.copy()))
                if lib.dates: steps[-1]["dates"]=lib.dates
                return reply.get("confirmation")
            def policy(label,keys,options,proof=None,status=0,mode="policy-pair"):
                cmd=base.copy()
                for k in keys:
                    asset,master=lib.ids[k]
                    cmd+=["--asset-id",asset,"--master-id",master,"--downloaded-name",k+".JPG"]
                cmd.extend(str(listing_file) if x=="list" else x for x in options)
                cmd+=["--dry-run"] if proof is None else ["--confirm-write",proof]
                return run(label,cmd,status,mode,keys,options)
            if name in ("limit","undated"):
                policy(name,MEDIA,flags(name),status=2)
                listing_file.unlink()
                continue
            if name=="adoption-off":
                for label in ("unmanaged","again"):
                    if label=="again":
                        lib.absent=True
                        (folder/"new.JPG").write_bytes(MEDIA["second"])
                    policy(label,["asset"],["--prune-orphans"],status=1)
                listing_file.unlink()
                continue
            for k,raw in MEDIA.items():
                asset,master=lib.ids[k]
                if not (adopt or listing_case):
                    run("download-"+k,[exe,*endpoint,profile,"download",*zone,master,k+".JPG",digest(raw),*(["--motion",digest(MOVIE)] if lib.live and k=="asset" else [])],keys=[k])
                if adopt or listing_case:
                    opts=["--prune-orphans","--prune-orphans-adopt-existing"]
                    proof=policy("inspect-"+k,[k],opts)
                    if adopt and k=="asset":
                        sidecar=folder/"extra.JPG.xmp"
                        sidecar.write_bytes(b"changed")
                        policy("change-sidecar",[k],opts,proof,1)
                        sidecar.write_bytes(EXISTING[sidecar.name])
                    policy("own-"+k,[k],opts,proof)
                elif name in CLEAN:
                    run("baseline-"+k,[exe,*endpoint,profile,"baseline",*zone,asset,master,k+".JPG"],keys=[k])
            if name in CLEAN:
                if adopt: (folder/"new.JPG").write_bytes(MEDIA["second"])
                if lib.shared: lib.absent=True
                else: lib.trash.add("asset")
                lib.tags["asset"]=secrets.token_hex(16)
                opts=["--prune-orphans" if lib.shared else "--auto-delete"]
                if lib.shared:
                    policy("owner",["asset"],opts,status=1,mode="policy-pair-owner")
                    policy("empty",["asset"],opts,status=1,mode="policy-pair-empty")
                    policy("hidden",["asset"],opts,status=1,mode="policy-pair-hidden")
                else:
                    policy("not-trash",["asset"],opts,status=1,mode="policy-pair-not-trash")
                    old=policy("first",["asset"],opts)
                    lib.trash.clear()
                    policy("returned",["asset"],opts,old,1)
                    lib.trash.add("asset")
                    lib.tags["asset"]=secrets.token_hex(16)
                    policy("stale",["asset"],opts,old,1)
                policy("cut",["asset"],opts,status=1,mode="policy-pair-cut")
                if not lib.live:
                    proof=policy("preview",["asset"],opts)
                    policy("hold",["asset"],opts,proof)
                    policy("undo",["asset"],opts+["--restore"],proof)
                if adopt or lib.live:
                    # Additional reversible Direct opt-in. Never include these runs
                    # in the unsolicited-adoption comparison with upstream.
                    asset,master=lib.ids["asset"]
                    cmd=base+["--asset-id",asset,"--master-id",master,"--downloaded-name","asset.JPG",*opts,"--show-quarantine"]
                    chosen={"asset.JPG":MEDIA["asset"]}
                    if adopt:
                        for k in EXISTING:
                            (folder/k).write_bytes(EXISTING[k])
                            (folder/k).chmod(0o600)
                            cmd+=["--mirror-file",k]
                        chosen.update(EXISTING)
                    else:
                        chosen["asset.JPG.mov"]=MOVIE
                    expected=dict(files=[dict(name=k,bytes=len(v)) for k,v in chosen.items()],
                                  bytes=sum(map(len,chosen.values())),restoreFlag="--restore")
                    def tree():
                        return {f.name:f.read_bytes() for f in folder.iterdir()}
                    def attempt(args,status=0,mode="policy-pair",inject=None):
                        ident=start(mode)
                        original=tree()
                        p=subprocess.run(cmd+args,cwd=folder,env=dict(os.environ,PATH="/nonexistent",**(inject or {})),
                                         stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
                        confidential(p.stdout+p.stderr)
                        if p.stderr or p.returncode!=status:
                            if lib.live:
                                raise AssertionError("Live Photo quarantine status")
                            if not p.stdout:
                                raise AssertionError("Mirror invocation")
                            stage=json.loads(p.stdout)["stage"]
                            if stage=="local-copy":
                                raise AssertionError("Mirror local verification")
                            if stage=="approval":
                                raise AssertionError("Mirror approval")
                            raise AssertionError("Mirror selection or operation")
                        assert not lib.writes and lib.trash==({"asset"} if lib.live else set())
                        if status==247:
                            assert inject and not p.stdout
                            return ident,p.returncode,len(lib.writes),None
                        if status or "--dry-run" in args:
                            assert tree()==original
                        reply=json.loads(p.stdout)
                        if not status:
                            assert reply["ok"] and reply["quarantine"]==expected
                        return reply if inject is None else (ident,p.returncode,len(lib.writes),reply)
                    if adopt:
                        for mode in ("policy-pair-owner","policy-pair-empty","policy-pair-cut"):
                            attempt(["--dry-run"],1,mode)
                        for bad in ("extra.JPG","second.JPG","keep.txt"):
                            attempt(["--mirror-file",bad,"--dry-run"],1)
                    plan=attempt(["--dry-run"])
                    assert plan["stage"]=="planned"
                    apply=["--confirm-write",plan["confirmation"]]
                    if adopt:
                        sidecar=folder/"extra.JPG.xmp"
                        sidecar.write_bytes(b"edited")
                        attempt(apply,1)
                        sidecar.write_bytes(EXISTING[sidecar.name])
                        attempt(apply,1,"policy-pair-owner")
                        (folder/"late.JPG").write_bytes(MEDIA["second"])
                    original=tree()
                    assert attempt(apply)["stage"]=="quarantined"
                    held=tree()
                    assert {k:v for k,v in held.items() if not k.startswith(".hold-")}=={k:v for k,v in original.items() if k not in chosen and not k.startswith(".hold-")}
                    assert sorted(v for k,v in held.items() if k.startswith(".hold-") and k not in original)==sorted(chosen.values())
                    assert attempt(apply)["stage"]=="quarantined" and tree()==held
                    restore=apply+["--restore"]
                    assert attempt(restore)["stage"]=="restored-local"
                    import stop_matrix
                    stops[name]=stop_matrix.exercise(folder,chosen,attempt,apply,restore,trace)
                    assert attempt(apply)["stage"]=="quarantined"
                    collision=folder/next(reversed(chosen))
                    collision.write_bytes(b"new")
                    attempt(restore,1)
                    collision.rename(folder/"saved.txt")
                    assert attempt(restore)["stage"]=="restored-local"
                    assert tree()=={**original,"saved.txt":b"new"}
                    attempt(restore,1)
                    if lib.live:
                        (folder/"saved.txt").rename(Path(root)/secrets.token_hex(14))
                        reversible=opts+["--show-quarantine"]
                        safe=policy("reversible",["asset"],reversible)
                        policy("cross-mode",["asset"],opts,safe,1)
                        proof=policy("preview",["asset"],opts)
                        policy("hold",["asset"],opts,proof)
                        policy("repeat",["asset"],opts,proof,1)
            else:
                opts=flags(name)
                if name in AGE:
                    opts+=["--as-of",str(lib.dates["clock"])]
                if name in AGE and name not in ("zero-days","spring"):
                    policy("batch",MEDIA,opts,status=1)
                    policy("recent",["second"],opts,status=1)
                    proof=policy("preview",["asset"],opts)
                    if name=="edge":
                        # The second member becomes eligible one second later.
                        advanced=opts[:-1]+[str(lib.dates["clock"]+1)]
                        policy("expired",["asset"],advanced,proof,1)
                        assert not lib.writes
                    policy("commit",["asset"],opts,proof)
                    assert lib.writes==["asset"]
                    listing_file.unlink()
                    continue
                proof=policy("preview",MEDIA,opts)
                if name=="partial":
                    second=folder/"second.JPG"
                    second.write_bytes(MEDIA["asset"])
                    policy("changed",MEDIA,opts,proof,1)
                    assert not lib.writes
                    second.write_bytes(MEDIA["second"])
                    policy("alias",MEDIA,opts,proof,1,"policy-pair-alias")
                    policy("cut",MEDIA,opts,proof,1,"policy-pair-cut")
                    policy("wrong-proof",MEDIA,opts,"0"*64,1)
                    policy("partial",MEDIA,opts,proof,0,"policy-pair-partial")
                    assert lib.writes==["asset"]
                    policy("repeat",MEDIA,opts,proof,1)
                    listing_file.write_text(listing(name).splitlines(keepends=True)[1])
                    opts=["--delete-list","list"]
                    proof=policy("replan",["second"],opts)
                    policy("resume",["second"],opts,proof)
                else:
                    policy("commit",MEDIA,opts,proof)
                    policy("repeat",MEDIA,opts,proof,1)
                assert lib.writes==list(MEDIA)
            assert (folder/"keep.txt").read_bytes()==b"untouched"
            print("Direct policy",name,len(steps),len(lib.writes),flush=True)
            listing_file.unlink()
    witness.raw.clear()
    Path(os.environ["FL_INSTALLED_OPTIONS"]).with_name("policy-stops.json").write_text(
        json.dumps(bound(stops,digest(binary.read_bytes()))))
    Path(os.environ["FL_INSTALLED_OPTIONS"]).with_name("policy-links.json").write_text(
        json.dumps(bound(witness.links,digest(binary.read_bytes()))))
    return bound(results,digest(binary.read_bytes()))
