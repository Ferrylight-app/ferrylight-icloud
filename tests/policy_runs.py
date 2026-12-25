"""Fresh, one-owner backups observed outside the packaged CLI."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from option_matrix import digest, bound


def run(binary,ca,port,profile,root,start,trace,confidential,asset,master,still,movie,kept):
    records={}
    with tempfile.TemporaryDirectory(dir=root) as work:
        folder=Path(work)
        path=folder/"asset.JPG"
        moving=folder/"asset.JPG.mov"
        unrelated=folder/"other.JPG"
        unrelated.write_bytes(b"untouched")
        for file,raw in ((path,still),(moving,movie)):
            file.write_bytes(raw)
            file.chmod(0o600)
        listing=folder/"list"
        line=f"asset.JPG\t{len(still)}"
        def call(label,flags,expected,proof=None,behavior="safe-ok"):
            case=start(behavior)
            argv=["direct","--local-ca",str(ca),"--port",str(port),"-u",profile,"-d",str(folder),
                  "--asset-id",asset,"--master-id",master,"--downloaded-name",path.name,*flags]
            argv+=["--dry-run"] if proof is None else ["--confirm-write",proof]
            p=subprocess.run([binary,*argv],cwd=folder,capture_output=True,stdin=subprocess.DEVNULL,
                             env=dict(os.environ,PATH="/nonexistent"),timeout=20)
            confidential(p.stdout+p.stderr)
            assert all(v.encode() not in p.stdout+p.stderr for v in (asset,master,profile,str(folder)))
            assert p.returncode==expected and not p.stderr,(label,p.returncode,len(p.stderr),trace())
            reply=json.loads(p.stdout) if p.stdout else {}
            assert (not reply and expected==2 and not trace()) or reply["ok"]==(expected==0)
            assert unrelated.read_bytes()==b"untouched"
            held=sorted(folder.glob(".hold-*"))
            if held:
                assert len(held)==2 and not path.exists() and not moving.exists()
                assert {x.read_bytes() for x in held}=={still,movie}
            else:
                assert path.read_bytes()==still and moving.read_bytes()==movie
            records[label]=dict(id=case,flags=flags,apply=proof is not None,code=p.returncode,
                                stage=reply.get("stage"),calls=trace(),held=bool(held),writes=kept["writes"],
                                trash=kept["trash"],files=sorted(digest(x.read_bytes()) for x in folder.iterdir() if x!=listing),
                                stderr=digest(p.stderr))
            return reply.get("confirmation")
        prune=["--prune-orphans"]
        adopt=prune+["--prune-orphans-adopt-existing"]
        call("unmanaged",prune,1)
        plan=call("adopt-plan",adopt,0)
        call("adopt-conflict",adopt,1,"0"*64)
        call("adopt",adopt,0,plan)
        call("readopt",adopt,1,plan)
        standard=["--delete-after-download"]
        age=["--keep-icloud-recent-days","2"]
        batch=["--delete-list","list"]
        listing.write_text(line+"\n")
        call("undated",batch,2)
        call("allow",batch+["--delete-list-allow-undated"],0)
        listing.write_text(line+"\t1700000000\nother.JPG\t1\t1700000000\n")
        call("limit",batch+["--delete-list-max","1"],2)
        call("multiple",batch,2)
        listing.write_text(line+"\t1700000001\n")
        call("wrong-date",batch,1)
        listing.write_text("asset.JPG\t1\t1700000000\n")
        call("wrong-size",batch,1)
        call("recent",["--keep-icloud-recent-days","20000"],1)
        listing.write_text(line+"\t1700000000\n")
        listed=call("listed",batch,0)
        call("limited",batch+["--delete-list-max","1"],0)
        call("age",age,0)
        confirm=call("downloaded",standard,0)
        call("cut",standard,1,confirm,"safe-cut")
        call("switch",standard,1,confirm,"switch")
        call("ambiguous",standard,1,confirm,"safe-other-owner")
        call("stale",standard,1,confirm,"safe-stale")
        call("mismatch",standard,1,listed)
        call("trash",batch,0,listed)
        call("repeat",batch,1,listed)
        assert kept==dict(trash=True,writes=1)
        for label,flags in (("auto",["--auto-delete","--show-quarantine"]),("prune",prune)):
            token=call(label+"-plan",flags,0)
            call(label+"-cut",flags,1,token,"safe-shift")
            call(label+"-hold",flags,0,token)
            call(label+"-restore",flags+["--restore"],0,token)
        for label,flags in (("allow",batch+["--delete-list-allow-undated"]),("limited",batch+["--delete-list-max","1"]),
                            ("age",age),("downloaded",standard)):
            kept.update(trash=False,writes=0)
            listing.write_text(line+("" if label=="allow" else "\t1700000000")+"\n")
            token=call(label+"-fresh",flags,0)
            call(label+"-write",flags,0,token)
            assert kept==dict(trash=True,writes=1)
    return bound(records,digest(binary.read_bytes()))
