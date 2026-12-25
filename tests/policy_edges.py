"""Synthetic error bodies and single-use media shared by both process tests."""
from pathlib import Path
from contextlib import ExitStack
import tempfile, os, sys, json, subprocess, threading, secrets
from http.server import ThreadingHTTPServer
from policy_pairs import MEDIA, MOVIE, digest

ITEMS={**MEDIA,"third":MEDIA["asset"][:2]+b"\xff\xfe\x00\x05tri"+MEDIA["asset"][2:]}
BODIES={"retry":b'{"serverErrorCode":"TRY_AGAIN_LATER","reason":"retry"}',
        "other":b'{"serverErrorCode":"OTHER_CONFLICT","reason":"retry"}',"object":b'{}',"empty":b"","null":b"null","cut":b"{}"}
EXT="3g2 3gp arw avi avif bmp cr2 cr3 crw dng gif heic heif jpeg jpg jxl m4v mov mp4 mpeg mpg nef nrf nrw orf pef png raf rw2 tif tiff webp".split()


def cases():
    for reason,body in BODIES.items():
        for count,i in [(1,0),(3,0),(3,1),(3,2)]:
            yield reason,body,list(ITEMS)[:count],i


def edge(reason,keys,i,step,p,changed,files,requests,before):
    import stream_capture
    before={k:digest(v) for k,v in sorted(before.items())}
    stream_capture.record("409",[reason,len(keys),i,step,digest(BODIES[reason]),sorted(before.items())],p.returncode,p.stdout,p.stderr)
    return dict(before=before,reason=reason,size=len(keys),position=i,step=step,body=digest(BODIES[reason]),status=p.returncode,
                signal=max(0,-p.returncode),stdout=digest(p.stdout),stderr=digest(p.stderr),
                writes=sorted(changed),files={k:digest(v) for k,v in files.items()},requests=requests)


def reference(public,*,only=False):
    import public_backup
    evidence=[]
    from option_reference import Peer
    with ThreadingHTTPServer(("127.0.0.1",0),Peer) as peer:
        threading.Thread(target=peer.serve_forever,daemon=True).start()
        peer.incomplete=False
        peer.dates=None
        peer.flag="partial"
        for reason,body,keys,i in cases():
            peer.policy={k:ITEMS[k] for k in keys}
            peer.removed=set()
            peer.conflict_id="p"+keys[i]
            peer.conflict_body=body
            peer.conflict_cut=reason=="cut"
            with tempfile.TemporaryDirectory() as work:
                root=Path(work)
                folder=root/"out"
                folder.mkdir(mode=0o700)
                (root/".pyicloud").mkdir(mode=0o700)
                (root/".pyicloud/alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
                for first in (True,False):
                    peer.calls=[]
                    peer.conflict=first
                    env=dict(PATH="/usr/bin:/bin",HOME=work,LC_ALL="C.UTF-8",TZ="UTC",PYTHONPATH=os.environ["PYTHONPATH"],
                             PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")
                    cmd=[sys.executable,"-B",Path(__file__).with_name("option_peer.py").resolve(),str(peer.server_port),"0",
                         *public_backup.ARGV]
                    before={x.name:x.read_bytes() for x in folder.iterdir()}
                    p=subprocess.run(cmd,cwd=root,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=40)
                    names=sorted(x.stem for x in folder.iterdir())
                    fatal=reason=="other"
                    assert not p.stderr and p.returncode==int(first and fatal)
                    assert p.stdout.count(b"Could not delete ")==int(first and reason=="retry")
                    selected=keys[:i+1] if first and fatal else keys
                    assert names==sorted(selected)
                    assert all((folder/(k+".JPG")).read_bytes()==ITEMS[k] for k in selected)
                    assert peer.removed=={"p"+k for k in selected if k!=keys[i]}
                    expected=selected if first else keys[i+1:] if fatal else []
                    assert [x for x in peer.calls if x.startswith(("conflict-","modify-"))]==[
                        ("conflict-p" if k==keys[i] else "modify-p")+k for k in expected]
                    evidence.append(edge(reason,keys,i,"first" if first else "repeat",p,[k[1:] for k in peer.removed],
                                         {x.name:x.read_bytes() for x in folder.iterdir()},
                                         [409 if x.startswith("conflict-") else 200 for x in peer.calls if x.startswith(("conflict-","modify-"))],before))
                    public.append(public_backup.capture(evidence[-1],p,peer.calls,cmd[5:]))
                    print("UP",reason,len(keys),i,first,p.returncode,p.stdout.count(b"Could not delete "),len(p.stderr),names,
                          [x for x in peer.calls if x.startswith(("conflict-","modify-"))],flush=True)
                folder.rename(root/"completed")
                folder.mkdir(mode=0o700)
                peer.removed=set()
                peer.calls=[]
                peer.conflict=True
                p=subprocess.run(cmd[:-1],cwd=root,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=40)
                assert p.returncode==0 and not peer.removed
                assert {x.name:x.read_bytes() for x in folder.iterdir()}=={k+".JPG":ITEMS[k] for k in keys}
                off=dict(evidence[-1],step="off",before={},status=p.returncode,stdout=digest(p.stdout),stderr=digest(p.stderr),
                         signal=max(0,-p.returncode),files={x.name:digest(x.read_bytes()) for x in folder.iterdir()},requests=[],writes=[])
                public.append(public_backup.capture(off,p,peer.calls,cmd[5:-1]))
        if only:
            peer.shutdown()
            return evidence
        from icloudpd.prune import MEDIA_EXTENSIONS
        assert MEDIA_EXTENSIONS=={"."+k for k in EXT}
        peer.policy=MEDIA
        peer.flag="prune-orphans-adopt-existing"
        peer.removed=set()
        for side,count in [("",32),(".xmp",32),("",33),("",51),("",96)]:
            with tempfile.TemporaryDirectory() as work:
                root=Path(work)
                folder=root/"out"
                folder.mkdir(mode=0o700)
                (root/".pyicloud").mkdir(mode=0o700)
                (root/".pyicloud/alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
                files=extras(side,count)
                (folder/"asset.JPG").write_bytes(ITEMS["asset"])
                (folder/"asset.JPG.xmp").write_bytes(b"managed")
                for k,v in files.items():
                    assert not (folder/k).exists()
                    (folder/k).write_bytes(v)
                peer.calls=[]
                env=dict(PATH="/usr/bin:/bin",HOME=work,LC_ALL="C.UTF-8",TZ="UTC",PYTHONPATH=os.environ["PYTHONPATH"],
                         PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")
                cmd=[sys.executable,"-B",Path(__file__).with_name("option_peer.py").resolve(),str(peer.server_port),"0",
                     "-u","alice","--library","SharedSync-one","-d","out","--folder-structure","none",
                     "--prune-orphans","--prune-orphans-adopt-existing"]
                p=subprocess.run(cmd,cwd=root,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=40)
                assert p.returncode==0 and not p.stderr and p.stdout.count(b"Quarantined ")==count
                assert {x.name:x.read_bytes() for x in (folder/".icloudpd-pruned").rglob("*") if x.is_file()}==files
                assert (folder/"asset.JPG").read_bytes()==ITEMS["asset"] and (folder/"asset.JPG.xmp").read_bytes()==b"managed"
                print("UP extensions",side,len(files),flush=True)
        peer.shutdown()
    return evidence


def extras(side,count):
    rows={"orphan."+k.upper()+side:k.encode() for k in EXT}
    for k in ["ASSET.jpg","ASSET.jpg.xmp","hidden.HeIc.XMP","asset.JPG.XMP","asset.JPG.Xmp","absent.JPG.Xmp","absent.JPG.xmp"]+[f"extra{i}.JPG" for i in range(count)]:
        if len(rows)==count: break
        rows[k]=k.encode()
    return rows


def installed(exe,ca,port,profile,root,start,trace,confidential,server,owner,rotate):
    from policy_direct import Library
    evidence=[]
    launcher=exe.with_name("ferrylight-download")
    endpoint=["direct","--local-ca",str(ca),"--port",str(port)]
    with tempfile.TemporaryDirectory(dir=root) as work, ExitStack() as pinned:
        hook=Path(work)/"cut.so"
        subprocess.run(["rustc","--edition","2021","--crate-type","cdylib","-C","panic=abort","-C","opt-level=s",
                        Path(__file__).with_name("support")/"stop.rs","-o",hook],check=True)
        def setup(case,keys):
            directory=Path(tempfile.mkdtemp(dir=work))
            peer=server.pair=Library(case,owner)
            peer.media={k:ITEMS[k] for k in keys}
            peer.ids={k:(secrets.token_hex(16),secrets.token_hex(16)) for k in keys}
            peer.tags={k:secrets.token_hex(16) for k in keys}
            args=[launcher,*endpoint,"-u",profile,"-d",str(directory)]
            if peer.shared: args+=["--library","SharedSync-one","--shared-owner",owner]
            for k,(asset,master) in peer.ids.items():
                args+=["--asset-id",asset,"--master-id",master,"--downloaded-name",k+".JPG"]
            return directory,peer,args

        def run(argv,expect=0,mode="policy-pair",step=None,**inject):
            start(mode)
            if step: before=files()
            p=subprocess.run(argv,cwd=folder,env=dict(os.environ,PATH="/nonexistent",**inject),
                             stdin=subprocess.DEVNULL,capture_output=True,timeout=240)
            confidential(p.stdout+p.stderr)
            reply=json.loads(p.stdout or b'{}')
            assert p.returncode in (expect if isinstance(expect,tuple) else (expect,)) and not p.stderr,(expect,p.returncode,len(p.stderr),reply.get("stage"),len(trace()))
            if step:
                evidence.append(edge(reason,keys,i,step,p,lib.writes,files(),[x[2] for x in trace() if x[1]=="modify"],before))
            return reply

        def download(keys):
            for k in keys:
                run([exe,*endpoint,profile,"download","PrimarySync",lib.ids[k][1],k+".JPG",digest(ITEMS[k]),
                     *(["--motion",digest(MOVIE)] if lib.live and k=="asset" else [])])

        def files():
            return {p.name:p.read_bytes() for p in folder.iterdir()}

        for reason,body,keys,i in cases():
            folder,lib,base=setup("partial",keys)
            for bad in [base[-6:],base[-2:]]:
                run(base+bad+["--delete-after-download","--dry-run"],2)
                assert not trace() and not files()
            download(keys)
            base+=["--delete-after-download"]
            plan=run(base+["--dry-run"])
            apply=base+["--confirm-write",plan["confirmation"]]
            lib.conflict_id=keys[i]
            lib.conflict_body=body
            lib.conflict_cut=reason=="cut"
            fatal=reason in ("other","empty","null","cut")
            result=run(apply,int(fatal),"policy-pair-partial",step="first")
            expected=keys[:i]+([] if fatal else keys[i+1:])
            assert [x[2] for x in trace() if x[1]=="modify"]==[200]*i+[409]+([] if fatal else [200]*(len(keys)-i-1))
            assert lib.writes==expected and result["ok"] is False
            if len(keys)==1 and fatal:
                assert result["deleteFailure"]=={"empty":"invalid","cut":"truncated","null":"null","other":"rejected"}[reason]
            else:
                assert result["stage"]==("inspect" if fatal else "conflict")
                if fatal:
                    assert result["failure"]=={"empty":"invalid","cut":"truncated","null":"null","other":"rejected"}[reason]
                assert result["completed"]==len(expected) and result["unconfirmed"]==len(keys)-len(expected)
            run(apply,1,step="stale")
            assert all(x[1]!="modify" for x in trace())
            # Only TRY_AGAIN_LATER clears the 409 fence. Even {} keeps the
            # subject pending although the launcher continued with other rows.
            pending=reason!="retry"
            new=run(base+["--dry-run"],int(pending),step="repeat")
            assert not evidence[-1]["requests"] and "confirmation" not in new
            if pending:
                assert new["ok"] is False
                assert new["stage"]==("pending-review" if len(keys)==1 else "preflight")
            else:
                assert new["ok"] is True and new["stage"]=="skipped"
            tail=keys[i+1:] if fatal else []
            if tail:
                # Same profile and directory. Explicitly select only untouched pairs.
                rest=[launcher,*endpoint,"-u",profile,"-d",str(folder)]
                for k in tail:
                    a,m=lib.ids[k]
                    rest+=["--asset-id",a,"--master-id",m,"--downloaded-name",k+".JPG"]
                rest+=["--delete-after-download"]
                fresh=run(rest+["--dry-run"],step="replan")
                assert not evidence[-1]["requests"] and fresh["ok"] is True and fresh["stage"]=="planned"
                assert fresh["confirmation"]!=plan["confirmation"]
                done=run(rest+["--confirm-write",fresh["confirmation"]],step="resume")
                assert done["ok"] is True and done["stage"]=="retained"
                if len(tail)>1:
                    assert type(done["completed"]) is int and done["completed"]==len(tail)
                assert evidence[-1]["requests"]==[200]*len(tail)
            assert lib.attempts==keys
            assert lib.writes==keys[:i]+keys[i+1:] and files()=={k+".JPG":ITEMS[k] for k in keys}
            print("Direct",reason,len(keys),i,lib.writes,flush=True)

        profile=rotate()
        folder,lib,base=setup("partial",["asset","second"])
        compat=base[:-12]+["--folder-structure","none"]
        plan=run(compat+["--delete-after-download"])
        assert files()=={k+".JPG":v for k,v in lib.media.items()} and not lib.writes
        assert run(compat+["--keep-icloud-recent-days","2","--dry-run"])["stage"]=="planned"
        apply=compat+["--delete-after-download","--confirm-write",plan["confirmation"]]
        assert run(apply)["completed"]==2
        run(apply,1)
        assert lib.writes==["asset","second"]
        for point,left in [("b1",2),("a1",1),("b2",1),("a2",0),("c2",1),("replace",1)]:
            folder,lib,base=setup("auto-delete",["asset","second"])
            download(["asset"])
            # The conflict deliberately leaves a pending receipt for an unlinked still.
            # Keep its inode allocated until the last independent mirror check.
            if point=="replace":
                pinned.enter_context((folder/"asset.JPG").open("rb"))
            a,m=lib.ids["asset"]
            run([exe,*endpoint,profile,"baseline","PrimarySync",a,m,"asset.JPG"])
            lib.trash.add("asset")
            lib.tags["asset"]=secrets.token_hex(16)
            base=base[:-6]+["--auto-delete"]
            plan=run(base+["--dry-run"])
            assert run(base[:-7]+["--auto-delete"])["confirmation"]==plan["confirmation"]
            apply=base+["--confirm-write",plan["confirmation"]]
            run(apply,130 if point=="c2" else 247,LD_PRELOAD=str(hook),FL_STOP_UNLINK="a1" if point=="replace" else point)
            before=files()
            assert len(before)==left and all(k.startswith(".hold-") for k in before)
            if left: assert MOVIE in before.values()
            if point=="replace":
                target=folder/next(iter(before))
                target.rename(Path(work)/"original")
                target.write_bytes(MOVIE)
                target.chmod(0o600)
                run(apply,1)
                assert files()==before
                continue
            foreign=folder/"asset.JPG"
            foreign.write_bytes(b"foreign")
            assert run(apply,1)["unconfirmed"]>=left
            assert files()==dict(before,**{"asset.JPG":b"foreign"})
            foreign.rename(Path(work)/point)
            run(apply,1,"policy-pair-not-trash")
            assert files()==before
            assert run(apply)["stage"]=="deleted-local"
            run(apply,1)
            assert not files()
            print("unlink",point,left,flush=True)

        for side,count in [("",32),(".xmp",32),("",33),("",51),("",96)]:
            profile=rotate()
            folder,lib,base=setup("prune-orphans-adopt-existing",["asset","second"])
            base=base[:-6]+["--prune-orphans","--prune-orphans-adopt-existing"]
            initial={**extras(side,count),"asset.JPG":ITEMS["asset"],"keep.txt":b"safe","asset.JPG.xmp":b"managed"}
            for k,v in initial.items():
                assert not (folder/k).exists()
                (folder/k).write_bytes(v)
                (folder/k).chmod(0o600)
            extra=folder/"overflow.JPG"
            extra.hardlink_to(folder/"asset.JPG")
            dry=base+["--dry-run"]
            run(dry,1)
            extra.unlink()
            run(dry,1,"policy-pair-cut")
            run(dry,1,"policy-pair-owner")
            for n in range(2,202):
                k="synthetic"+str(n)
                lib.media[k]=ITEMS["second"]
                lib.ids[k]=(secrets.token_hex(16),secrets.token_hex(16))
                lib.tags[k]=secrets.token_hex(16)
            run(dry,1)
            del lib.ids[k]
            proof=run(dry)["confirmation"]
            assert run(base[:-8]+base[-2:])["confirmation"]==proof
            assert files()==initial
            apply=base+["--confirm-write",proof]
            run(apply,247,LD_PRELOAD=str(hook),FL_STOP_MOVE="1")
            run(apply)
            held=files()
            assert len([k for k in held if k.startswith(".hold-")])==count and held["keep.txt"]==b"safe"
            assert all(held[k]==initial[k] for k in ("asset.JPG","asset.JPG.xmp"))
            lib.absent=True
            assert run(base[:-8]+["--prune-orphans"])["stage"]=="planned"
            lib.absent=False
            target=folder/next(iter(initial))
            target.write_bytes(b"foreign")
            restore=apply+["--restore"]
            run(restore,1)
            assert files()=={**held,target.name:b"foreign"}
            target.rename(Path(work)/("collision"+side+str(count)))
            run(restore,247,LD_PRELOAD=str(hook),FL_STOP_MOVE="1")
            run(restore)
            run(restore,1)
            assert files()==initial
            print("Direct extensions",side,count,flush=True)
        # Real backup receipts and ordered lists above the old 32-item cap.
        profile=rotate()
        folder,lib,base=setup("partial",["asset","second"])
        for n in range(2,51):
            k=f"still{n}"
            lib.media[k]=ITEMS["asset"]
            lib.ids[k]=(secrets.token_hex(16),secrets.token_hex(16))
            lib.tags[k]=secrets.token_hex(16)
        compat=base[:-12]+["--folder-structure","none"]
        assert run(compat+["--delete-after-download"])["total"]==51
        assert files()=={k+".JPG":v for k,v in lib.media.items()} and not lib.writes
        tsv=Path(work)/"list"
        rows=[f"{k}.JPG\t{len(value)}\t1700000000\n" for k,value in lib.media.items()]
        select=compat+["--delete-list",str(tsv),"--dry-run"]
        for n in (32,33,50,51):
            tsv.write_text("".join(rows[:n]))
            if n==51:
                run(select,2)
                assert not trace()
            plan=run(select+([] if n<51 else ["--delete-list-max","51"]))
            assert plan["stage"]=="planned" and plan["total"]==n and not lib.writes
            print("Direct list",n,flush=True)
        for text in (rows[0]*2,rows[0].split("\t1700")[0]+"\n"):
            tsv.write_text(text)
            run(select,2)
            assert not trace()
        assert run(select+["--delete-list-allow-undated"])["stage"]=="planned"
        assert not lib.writes
    return evidence
