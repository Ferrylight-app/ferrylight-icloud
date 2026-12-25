"""Real CLI and pinned icloudpd pruning on equivalent synthetic shared libraries."""
from pathlib import Path
from types import SimpleNamespace
import hashlib
import json
import logging
import os
import subprocess
import sys
import tempfile


def inventory(rows,hidden=()):
    def section(items):
        return dict(count=len(items),records=[dict(id=k,record="asset-"+k,names=[v]) for k,v in items])
    page=dict(cursor="v1",visible=section(rows),hidden=section(hidden))
    return dict(before=page,after=page)


def original(directory,data,keep,adopt=False):
    from icloudpd.prune import PruneSnapshot
    from icloudpd.paths import remove_unicode_chars
    def rows(name):
        return [SimpleNamespace(id=row["id"],_asset_record={"recordName":row["record"]},names=row["names"])
                for row in data["before"][name]["records"]]
    library=SimpleNamespace(all=rows("visible"),hidden=rows("hidden"))
    def paths(photo):
        return tuple(str(directory/(v if keep else remove_unicode_chars(v))) for v in photo.names)
    snapshot=PruneSnapshot(str(directory),"fixture")
    try:
        snapshot.finish(logging.getLogger(),library,False,adopt_existing=paths if adopt else None)
    finally:
        snapshot.close()


def files(directory):
    return {f.name:f.read_bytes() for f in directory.iterdir() if not f.name.startswith(".")}


def exercise(keep,compare):
    with tempfile.TemporaryDirectory() as work:
        root=Path(work)
        destination=root/"local"
        baseline=root/"ref"
        filename="snow-雪.jpg" if keep else "snow-.jpg"
        items={filename:b"pic",filename+".xmp":b"metadata","hidden.mov":b"clip","gone.heic":b"orphan","other.txt":b"keep"}
        for directory in [destination,baseline]:
            directory.mkdir(mode=0o700)
            for name,data in items.items():
                (directory/name).write_bytes(data)
        cmd=[sys.executable,"-I","clients/mirror.py","-u","fixture-user","--directory",str(destination),
             "--library","SharedSync-one","--folder-structure","none","--prune-orphans"]
        if keep:
            cmd.append("--keep-unicode-in-filenames")
        def run(data,adopt=False,confirm=None,code=0,extra=(),interrupt=False):
            flags=["--confirm-write",confirm] if confirm else ["--dry-run"]
            if adopt:
                flags.append("--prune-orphans-adopt-existing")
            argv=cmd
            if not interrupt and os.getenv("FL_OPTION_LOG"):
                argv=cmd[:2]+["clients/downloader.py",str(Path.cwd()),"mirror"]+cmd[3:]
            if interrupt:
                injection="""import os,runpy,sys
rename=os.rename
def stop(*args,**kw):
    rename(*args,**kw)
    raise KeyboardInterrupt
os.rename=stop
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name='__main__')
"""
                argv=cmd[:2]+["-c",injection]+cmd[2:]
            p=subprocess.run(argv+flags+list(extra),input=json.dumps(data).encode(),timeout=8,capture_output=True,
                             env={"FERRYLIGHT_TEST_MIRROR":"disposable","PATH":"/usr/bin:/bin"})
            assert p.returncode==code,(p.returncode,p.stderr)
            if code:
                assert not p.stdout
                return
            from option_runs import observed
            assert not p.stderr
            observed(cmd+flags)
            return json.loads(p.stdout)
        current=inventory([("snow","snow-雪.jpg")],[("movie","hidden.mov")])
        for bad in [inventory([]),inventory([("a","../bad.jpg")]),inventory([("a","x.jpg")],[("a","x.jpg")]),
                    inventory([("a","X.jpg"),("b","x.jpg")]),dict(before=current["before"],after={})]:
            run(bad,True,code=1)
        run(current,True,extra=["--library","PrimarySync"],code=2)
        link=destination/"alias.jpg"
        link.symlink_to(baseline/filename)
        run(current,True,code=1)
        link.unlink()
        assert files(destination)==items and len(list(destination.iterdir()))==len(items)
        first=run(current,True)
        assert first["quarantine"]==["gone.heic"] and first["tracked"]==3
        (destination/"gone.heic").write_bytes(b"edited")
        run(current,True,first["confirm"],1)
        (destination/"gone.heic").write_bytes(b"orphan")
        batch=run(current,True,first["confirm"])["batch"]
        assert (destination/batch/"gone.heic").read_bytes()==b"orphan"
        run(current,extra=["--library","SharedSync-other"],code=1)
        if compare:
            original(baseline,current,keep,True)
            assert files(destination)==files(baseline)
        for directory in [destination,baseline]:
            (directory/filename).write_bytes(b"edited")
        next_page=inventory([("movie","hidden.mov")])
        second=run(next_page)
        assert second["changed"]==[filename] and second["quarantine"]==[filename+".xmp"]
        run(next_page,confirm=second["confirm"])
        if compare:
            original(baseline,next_page,keep)
            assert files(destination)==files(baseline)
        assert not run(next_page)["quarantine"]
        created=destination/"new.jpg"
        created.write_bytes(b"new")
        upload=inventory([("movie","hidden.mov"),("new","new.jpg")])
        upload["receipts"]={"new.jpg":"0"*64}
        run(upload,code=1)
        upload["receipts"]["new.jpg"]=hashlib.sha256(b"new").hexdigest()
        run(upload,confirm=run(upload)["confirm"])
        assert run(next_page)["quarantine"]==["new.jpg"]
        extra=destination/"new2.jpg"
        extra.write_bytes(b"new2")
        upload=inventory([("movie","hidden.mov"),("new","new.jpg"),("new2","new2.jpg")])
        upload["receipts"]={"new2.jpg":hashlib.sha256(b"new2").hexdigest()}
        run(upload,confirm=run(upload)["confirm"])
        stale=run(next_page)
        assert stale["quarantine"]==["new.jpg","new2.jpg"]
        run(next_page,confirm=stale["confirm"],interrupt=True,code=130)
        assert extra.read_bytes()==b"new2" and not created.exists()
        run(next_page,confirm=stale["confirm"],code=1)
        resume=run(next_page)
        assert resume["quarantine"]==["new2.jpg"]
        run(next_page,confirm=resume["confirm"])
        assert not run(next_page)["quarantine"]
        assert sorted(f.read_bytes() for f in destination.glob(".ferrylight-orphans-*/new*.jpg"))==[b"new",b"new2"]
        assert files(baseline)["other.txt"]==b"keep"


if __name__=="__main__":
    for keep in (False,True):
        exercise(keep,sys.argv[1:]==["--reference"])
    print("PASS flat mirror adoption, Unicode, receipt pruning, stale edits and repeat")
