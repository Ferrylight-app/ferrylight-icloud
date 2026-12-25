"""Execute both CLIs against separate copies of the same synthetic storage scenario."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from mirror import inventory
from observations import compare, digest, invocation
from pinned_engine import oracle


def snapshot(root):
    return {str(p.relative_to(root)):digest(p.read_bytes()) for p in root.rglob("*") if p.is_file()}


def attempt(key, mode, owner, root, flags, local, photo, deleted=False, doc=None):
    with tempfile.TemporaryDirectory() as work:
        other=Path(work)
        for f in root.iterdir():
            if f.is_file():
                (other/f.name).write_bytes(f.read_bytes())
        initial=snapshot(root)
        assert initial==snapshot(other)
        fixture=dict(files=initial,asset=photo,deleted=deleted,inventory=doc)
        if "--delete-list" in flags:
            fixture["list"]=digest(Path(flags[flags.index("--delete-list")+1]).read_bytes())
        common=["--log-level","error","--dry-run",*flags]
        media=(root/photo["name"]).read_bytes()
        assert photo["size"]==len(media)
        fixture["media"]=digest(media)
        args=["--directory",work,"--folder-structure","none",*common]
        status,out,err,seen,baseline=oracle(args,owner=owner,fixture=fixture,photo=photo,deleted=deleted,media_bytes=media)
        cmd=[sys.executable,"-I","clients/downloader.py",str(Path(sys.argv[1]).resolve().parent),mode,
             "-u",owner,"--directory",str(root),*common,*local]
        run=invocation(cmd,fixture)
        env=None if doc is None else dict(FERRYLIGHT_TEST_MIRROR="disposable",PATH="/usr/bin:/bin")
        p=subprocess.run(cmd,input=json.dumps(doc).encode() if doc else b"",env=env,capture_output=True,timeout=15)
        assert p.args==cmd and p.returncode==0 and status==0,(key,status,p.returncode)
        files=snapshot(root)
        ref=snapshot(other)
        assert files==initial and not p.stderr
        compare("options",key+".success",(status,out,err,dict(files=ref,media=seen.count("media"))),
                (p.returncode,p.stdout,p.stderr,dict(files=files,media=0)),baseline,run)


def retention(cmd,root,content,items,deleted):
    key="pair"
    name="pair.HEIC"
    from media_wire import PHOTO_TYPE
    photo=dict(key=key,name=name,size=len(content),date=1700000000000,uti=PHOTO_TYPE)
    local=["--test-ca",cmd[4]]
    if deleted:
        attempt("--auto-delete","retention",cmd[2],root,["--auto-delete"],
                [*local,"--asset-id",key,"--downloaded-name",name],photo,True)
        return
    for flag in ("--delete-list","--delete-list-max","--delete-list-allow-undated"):
        flags=["--delete-list",str(items)]
        if flag=="--delete-list-max":
            flags.extend([flag,"1"])
        if flag=="--delete-list-allow-undated":
            flags.append(flag)
        items.write_text(f"{name}\t{len(content)}"+("" if flag=="--delete-list-allow-undated" else "\t1700000000"))
        before=items.read_bytes()
        attempt(flag,"retention",cmd[2],root,flags,local,photo)
        assert items.read_bytes()==before
    for flags in (["--keep-icloud-recent-days","1"],["--delete-after-download"]):
        attempt(flags[0],"retention",cmd[2],root,flags,[*local,"--downloaded-name",name],photo)


def mirror():
    for key in ("--prune-orphans","--prune-orphans-adopt-existing","--keep-unicode-in-filenames"):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            name="snow-雪.JPG" if key=="--keep-unicode-in-filenames" else "image.JPG"
            (root/name).write_bytes(b"pic")
            (root/"unknown.jpg").write_bytes(b"unmanaged")
            flags=["--prune-orphans","--library","SharedSync-one"]
            if key!="--prune-orphans":
                flags.append(key)
            attempt(key,"mirror","fixture-user",root,flags,["--folder-structure","none"],
                    dict(key="image",name=name,size=3),doc=inventory([("image",name)]))


def check_media_types():
    # Keep the mismatched-type control. A JPEG advertised under a HEIC
    # basename makes the pinned downloader check the .JPG sibling instead.
    from media_wire import PHOTO_TYPE, SMALL
    for uti in ("public.jpeg",PHOTO_TYPE):
        with tempfile.TemporaryDirectory() as work:
            photo=dict(key="pair",name="pair.HEIC",size=len(SMALL),date=1700000000000,uti=uti)
            target=Path(work)/photo["name"]
            target.write_bytes(SMALL)
            for flags in (["--delete-after-download"],["--keep-icloud-recent-days","1"]):
                status,out,err,seen,_=oracle(["--directory",work,"--folder-structure","none","--dry-run",*flags],
                                             photo=photo,media_bytes=SMALL)
                assert (status,out,err)==(0,"","")
                assert seen.count("media")==int(uti=="public.jpeg")
                assert list(Path(work).iterdir())==[target] and target.read_bytes()==SMALL


if __name__=="__main__":
    check_media_types()
    mirror()
