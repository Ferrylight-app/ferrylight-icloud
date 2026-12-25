"""Common disposable media, normalized observations and isolated icloudpd policy runs."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer

from option_matrix import bound,digest,network

MEDIA={"asset":network.JPEG,"second":network.JPEG[:2]+b"\xff\xfe\x00\x05two"+network.JPEG[2:]}
MOVIE=Path(__file__).with_name("pattern.mp4").read_bytes()
EXISTING={"extra.JPG":MEDIA["asset"],"extra.JPG.xmp":b"<xmp/>"}
DATE=1700000000
CLEAN=("auto-delete","prune-orphans","prune-orphans-adopt-existing")
NAMES=(*CLEAN,"delete-after-download","keep-icloud-recent-days","delete-list","delete-list-allow-undated","delete-list-max")


# Epoch seconds shared by two subprocesses. The spring and autumn
# pairs span a DST change. Hours before the threshold are not rounded.
DAY=86400
NOON=1700049600  # 2023-11-15 12:00 UTC
AGE={
    "mixed":(NOON,3*DAY,DAY,"UTC"),
    "unknown-age":(NOON,3*DAY,None,"UTC"),
    "zero-days":(NOON,3600,0,"UTC"),
    "whole-days":(NOON,2*DAY+43201,DAY,"UTC"),
    "morning":(NOON,54*3600,DAY,"UTC"),
    "edge":(NOON,2*DAY,2*DAY-1,"UTC"),
    "edge-plus":(NOON,2*DAY+1,2*DAY-1,"UTC"),
    "midnight":(NOON+43200,2*DAY,2*DAY-1,"UTC"),
    "tokyo":(NOON,2*DAY,2*DAY-1,"Asia/Tokyo"),
    "west":(NOON,54*3600,2*DAY-1,"America/Los_Angeles"),
    "spring":(1710158400,3*DAY,47*3600+1800,"America/Los_Angeles"),
    "autumn":(1730721600,3*DAY,48*3600+1800,"America/Los_Angeles"),
    "future":(NOON,0,-1,"UTC"),
}


def snapshot(name):
    clock,first,second,zone=AGE[name]
    return dict(clock=clock,asset=clock-first,second=None if second is None else clock-second,zone=zone)



CASES=(*NAMES,*AGE,"partial","limit","undated","adoption-off")
EXTRA={**dict.fromkeys(AGE,"keep-icloud-recent-days"),"adoption-off":"prune-orphans","partial":"delete-after-download","limit":"delete-list-max","undated":"delete-list-allow-undated"}


def flags(name):
    if name in AGE: return ["--keep-icloud-recent-days","0" if name in ("zero-days","future") else "2"]
    if name=="adoption-off": return ["--prune-orphans"]
    if name=="limit":
        return ["--delete-list","list","--delete-list-max","1"]
    if name=="undated":
        return ["--delete-list","list"]
    if name=="partial":
        return ["--delete-after-download"]
    if name.startswith("delete-list"):
        return ["--delete-list","list"]+({"delete-list-max":["--delete-list-max","2"],
                   "delete-list-allow-undated":["--delete-list-allow-undated"]}.get(name,[]))
    if name.endswith("adopt-existing"):
        return ["--prune-orphans","--prune-orphans-adopt-existing"]
    return ["--"+name]+(["2"] if name=="keep-icloud-recent-days" else [])


def listing(name):
    date="" if name.endswith("undated") else "\t"+str(DATE)
    return "".join(f"{k}.JPG\t{len(raw)}{date}\n" for k,raw in MEDIA.items())


def source(name,dates=None):
    values=[dates,digest(MOVIE),name,flags(name),DATE,listing(name),[(k,digest(b)) for k,b in MEDIA.items()],digest(Path(__file__).read_bytes())]
    return digest(json.dumps(values).encode())


def manifest(folder):
    result=[]
    for path in sorted(folder.rglob("*")):
        assert not path.is_symlink()
        if path.is_file():
            assert not path.name.endswith(".part")
            if path.name in (".icloudpd-prune.lock",".icloudpd-prune.json",".icloudpd-autodelete.lock",".icloudpd-autodelete.json"):
                continue
            kind="held" if ".icloudpd-pruned" in path.parts or path.name.startswith(".hold-") else "visible"
            leaf="asset.JPG" if path.name.startswith(".hold-") else path.name
            if path.name.endswith(".movie"): leaf="asset.JPG.mov"
            if path.name.startswith(".hold-") and ".adopt-" in path.name:
                leaf=path.name.split(".adopt-",1)[1]
            assert leaf in ("keep.txt","asset.JPG","second.JPG","asset.JPG.mov","asset.MOV","asset_JPG.MOV","new.JPG",*EXISTING),leaf
            result.append([kind,leaf,digest(path.read_bytes())])
    return sorted(result)


def reference(output,selected=CASES):
    from option_reference import Peer
    result={}
    with ThreadingHTTPServer(("127.0.0.1",0),Peer) as peer:
        threading.Thread(target=peer.serve_forever,daemon=True).start()
        peer.policy=MEDIA
        for name in selected:
            flag=EXTRA.get(name,name)
            shared=flag.startswith("prune")
            existing=name.endswith("adopt-existing") or name=="adoption-off"
            peer.policy=dict(MEDIA,motion=MOVIE) if name=="auto-delete" else MEDIA
            with tempfile.TemporaryDirectory() as work:
                root=Path(work)
                outside=root/"extra.JPG"
                outside.write_bytes(MEDIA["second"])
                folder=root/"out"
                folder.mkdir(mode=0o700)
                (folder/"keep.txt").write_bytes(b"untouched")
                vault=root/".pyicloud"
                vault.mkdir(mode=0o700)
                (vault/"alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
                if existing:
                    for k,raw in EXISTING.items(): (folder/k).write_bytes(raw)
                if existing or flag.startswith("delete-list"):
                    for k,raw in MEDIA.items():
                        (folder/(k+".JPG")).write_bytes(raw)
                (root/"list").write_text(listing(name))
                argv=["-u","alice"]
                if shared:
                    argv+=["--library","SharedSync-one"]
                if not flag.startswith("delete-list"):
                    argv+=["-d","out","--folder-structure","none"]
                argv+=flags(name)
                peer.flag=name
                peer.dates=snapshot(name) if name in AGE else None
                peer.removed=set()
                steps=[]
                for step in range(5 if name=="auto-delete" else 3 if existing or name=="partial" else 3 if shared else 1):
                    dry=existing and not step
                    if existing and step==2: (folder/"new.JPG").write_bytes(MEDIA["second"])
                    if name=="partial" and step==2:
                        (root/"list").write_text(listing(name).splitlines(keepends=True)[1])
                        argv=["-u","alice","--delete-list","list"]
                    peer.conflict=name=="partial" and not step
                    if name=="auto-delete" or shared:
                        absent=step in (1,3,4) if not shared else step>=1+int(existing)
                        peer.removed={"passet"} if absent else set()
                    peer.incomplete=name=="prune-orphans" and step==1
                    peer.calls=[]
                    env=dict(PATH="/usr/bin:/bin",HOME=work,LC_ALL="C.UTF-8",TZ="UTC",PYTHONPATH=os.environ["PYTHONPATH"],
                             PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")
                    if peer.dates:
                        env.update(FL_POLICY_CLOCK=str(peer.dates["clock"]),TZ=peer.dates["zone"])
                    cmd=[sys.executable,"-B",Path(__file__).with_name("option_peer.py").resolve(),str(peer.server_port),"0",*argv]
                    if dry: cmd.append("--dry-run")
                    before=manifest(folder)
                    tree=lambda: sorted((x.relative_to(folder),digest(x.read_bytes()) if x.is_file() else None) for x in folder.rglob("*"))
                    prior=tree()
                    p=subprocess.run(cmd,cwd=root,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=40)
                    assert outside.read_bytes()==MEDIA["second"]
                    if name in ("partial",CLEAN[2],CLEAN[0]):
                        assert not p.stderr
                        assert p.stdout.count(b"Could not delete ")==int(name=="partial" and not step)
                        assert p.stdout.count(b"Quarantined ")==([0,2,1][step] if name==CLEAN[2] else 0)
                        if name==CLEAN[0] and step==4:
                            assert p.stdout.count(b"Deleted ")==2
                    if dry or peer.incomplete: assert prior==tree()
                    steps.append(dict(id=secrets.token_hex(16),source=source(name,peer.dates),argv=argv+(["--dry-run"] if dry else []),status=p.returncode,
                                      out=digest(p.stdout),err=digest(p.stderr),before=before,after=manifest(folder),
                                      trashed=[] if shared else sorted(peer.removed),absent=sorted(peer.removed) if shared else [],server=peer.calls))
                    if peer.dates: steps[-1]["dates"]=peer.dates
                    print("Reference policy",name,step,p.returncode,len(peer.calls),len(peer.removed),flush=True)
                result[name]=steps
        peer.shutdown()
    report=bound(result,os.environ["OPTION_SOURCE"])
    if set(selected)==set(CASES):
        import policy_edges
        report["public"]=[]
        report["edges"]=policy_edges.reference(report["public"])
    Path(output).write_text(json.dumps(report))


if __name__=="__main__":
    reference(sys.argv[1],sys.argv[2:] or CASES)
