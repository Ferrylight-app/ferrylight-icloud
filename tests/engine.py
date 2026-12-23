"""Use the pinned CLI engine, replacing the account boundary with an isolated library."""
import itertools
from observations import compare,digest
import contextlib
import io
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import icloudpd.base as engine
import icloudpd.cli as reference
import network as net
from requests import Response
from pyicloud_ipd.services.photos import PhotoAsset

class Album(list):
    def __str__(self):
        return "Trip"


def collection():
    fields=dict(itemType=dict(value="public.jpeg"),filenameEnc=dict(value="asset.JPG",type="STRING"),
                resOriginalRes=dict(value=dict(size=len(net.blob),downloadURL="https://example.invalid",fileChecksum="AA==")),
                resOriginalFileType=dict(value="public.jpeg"))
    photo=PhotoAsset(dict(recordName="asset",fields=fields),dict(recordName="photo",fields={"assetDate":{"value":500}}))
    return Album([photo])


def oracle(flags):
    seen=[]
    def media(url,headers,stream):
        assert url=="https://example.invalid" and headers=={"Range":"bytes=0-"} and stream
        seen.append("media")
        reply=Response()
        reply.status_code=200
        reply._content=net.blob
        reply._content_consumed=True
        reply.headers["Content-Length"]=str(len(net.blob))
        return reply
    def login(*args):
        seen.append(args[5])
        album=collection()
        library=SimpleNamespace(albums={"Trip":album},all=album,ensure_indexing_checked=lambda:seen.append("index"),
                                indexing_state_ignored=False,indexing_check_failed_on_missing_index=False)
        return SimpleNamespace(photos=SimpleNamespace(session=SimpleNamespace(get=media),private_libraries={"PrimarySync":library},shared_libraries={}))
    with patch.object(engine,"authenticator",side_effect=login), \
         patch("socket.socket.connect",side_effect=AssertionError("unexpected network")), \
         patch("socket.getaddrinfo",side_effect=AssertionError("unexpected DNS")), \
         patch.object(sys,"argv",["icloudpd","--log-level","error","-u","alice",*flags]), \
         contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            code=reference.cli()
        except SystemExit as error:
            code=error.code
    return code,out.getvalue(),err.getvalue(),seen


gateway=[sys.executable,"-I","clients/downloader.py",str(Path(sys.argv[1]).resolve().parent),"gateway"]
with net.run() as host:
    root=Path(host)
    original={x.name:x.read_bytes() for x in root.iterdir()}
    net.mode="jpeg-library"
    cases=[["--auth-only"],["--list-libraries"],["-l"],["--library","PrimarySync","--list-albums"]]
    for mode in [["--only-print-filenames"],["--dry-run"]]:
        for opts in ([],["--size","original"],["--recent","0"],["--recent","1"],["--until-found","1"],
                     ["--skip-photos"],["--skip-videos"],["-a","Trip"],["--force-size"],["--threads-num","3"],
                     ["--watch-with-interval","0"],["--no-progress-bar"],["--ignore-indexing-state"],
                     ["--live-photo-size","medium"],["--align-raw","original"],["--until-found","0"]):
            cases.append(["--directory",host,"--folder-structure","none","--skip-live-photos",*mode,*opts])
    assert len(cases)==36
    grid=[]
    for mode,recent,until,size,skip,album in itertools.product(
            ["--only-print-filenames","--dry-run"],[[],["--recent","0"],["--recent","1"]],
            [[],["--until-found","0"],["--until-found","1"]],[[],["--size","original"]],
            [[],["--skip-photos"],["--skip-videos"]],[[],["-a","Trip"]]):
        grid.append(["--directory",host,"--folder-structure","none","--skip-live-photos",mode,*recent,*until,*size,*skip,*album])
    assert len(grid)==216
    covered=set()
    for i,flags in enumerate(cases+grid):
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*flags]
        p=subprocess.run(cmd,input=net.probes(),text=True,capture_output=True,timeout=10)
        status,out,err,seen=oracle(flags)
        assert (status,out,err)==(p.returncode,p.stdout,p.stderr)==(0,out,""),(flags,status,out,err,seen)
        key="engine."+str(i) if i<len(cases) else "grid."+str(i-len(cases))
        def result(code,stdout,stderr,media):
            return code,stdout.replace(host,"$DIR"),stderr,dict(media=media,writes=[])
        a=result(status,out,err,seen.count("media"))
        b=result(p.returncode,p.stdout,p.stderr,sum(path.startswith("/media?") for path,*_ in net.calls))
        compare("options",key,a,b)
        for option in ["-u",*flags]:
            if option.startswith("-") and option not in covered:
                compare("options",option+".success",a,b)
                covered.add(option)
        indexed="--list-albums" in flags or "-l" in flags or "--directory" in flags
        # Upstream opens a response even during dry-run. Gateway previews
        # deliberately avoid media requests. Keep this divergence visible.
        skipped="--skip-photos" in flags or any(
            key in ("--recent","--until-found") and value=="0" for key,value in zip(flags,flags[1:]))
        if "--dry-run" in flags and not skipped:
            assert seen.pop()=="media"
        assert seen==(["alice","index"] if indexed else ["alice"])
        assert len(net.calls)==(3 if indexed else 1)
        assert {x.name:x.read_bytes() for x in root.iterdir()}==original
    for folder in ("rust","reference"):
        (root/folder).mkdir(mode=0o700)
    for n in range(2):
        def download(folder):
            return ["-d",str(root/folder),"--folder-structure","none","--skip-live-photos","--temp-suffix",".tmp"]
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*download("rust")]
        p=subprocess.run(cmd,input=net.probes(),text=True,capture_output=True,timeout=10)
        status,out,err,seen=oracle(download("reference"))
        assert (status,out,err)==(p.returncode,p.stdout,p.stderr)==(0,"","")
        assert seen==["alice","index"]+([] if n else ["media"])
        assert [r for path,_,r in net.calls if path.startswith("/media?")]==([] if n else ["bytes=0-","bytes=9000-"])
        def inventory(folder):
            return sorted((p.name,digest(p.read_bytes())) for p in (root/folder).iterdir())
        compare("options","engine."+str(n+36),
                (status,out,err,dict(files=inventory("reference"),media=seen.count("media"))),
                (p.returncode,p.stdout,p.stderr,dict(files=inventory("rust"),media=sum(bool(r) for _,_,r in net.calls))))
        for folder in ("rust","reference"):
            entries={p.name for p in (root/folder).iterdir()}
            assert entries==({"asset.JPG","ferrylight.scope"} if folder=="rust" else {"asset.JPG"}),entries
            assert (root/folder/"asset.JPG").read_bytes()==net.blob
    assert len(cases)==36
    print("PASS pinned CLI engine streams, status, indexing, media, disk and restart")

    for name,flags in {
            "watch-list":["-l","--watch-with-interval","1"],
            "watch-auth":["--auth-only","--watch-with-interval","1"],
            "watch-print":["-d",host,"--only-print-filenames","--watch-with-interval","1"],
            "video":["-d",host,"--video-directory",host,"--skip-videos"],
            "screenshot":["-d",host,"--screenshot-directory",host,"--skip-screenshots"],
            "live":["-d",host,"--live-photo-directory",host,"--skip-live-photos"],
            "xmp":["-d",host,"--xmp-sidecar-only","--until-found","1"],
            "skip":["-d",host,"--skip-videos","--skip-photos"]}.items():
        net.calls.clear()
        before={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*flags]
        p=subprocess.run(cmd,input=net.probes(),text=True,capture_output=True,timeout=10)
        status,out,err,seen=oracle(flags)
        assert not net.calls and not seen
        assert before=={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
        compare("options","conflict."+name,(status,out,err,seen),(p.returncode,p.stdout,p.stderr,net.calls))
        assert (status,out,err)==(p.returncode,p.stdout,p.stderr) and status==2,name
    print("PASS 216 engine combinations and eight exact conflict diagnostics without IO")

    # Drive both implementations, including safety disagreements. No output
    # or paths are stored in the report. The temporary root must remain intact.
    extra={
        "--album":["--album","Trip"],"--skip-screenshots":["--skip-screenshots"],
        "--live-photo-mov-filename-policy":["--live-photo-mov-filename-policy","suffix"],
        "--xmp-sidecar":["--xmp-sidecar"],"--set-exif-datetime":["--set-exif-datetime"],
        "--temp-suffix":["--temp-suffix",".tmp"],
        "--video-directory":["--video-directory",host],
        "--screenshot-directory":["--screenshot-directory",host],
        "--live-photo-directory":["--live-photo-directory",host],
        "--username":[], "-d":[],
    }
    for key,options in extra.items():
        flags=["-d",host,"--folder-structure","none","--only-print-filenames",*options]
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"--username","alice",*flags]
        p=subprocess.run(cmd,input=net.probes(),text=True,capture_output=True,timeout=10)
        status,out,err,seen=oracle(flags)
        assert before=={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
        assert not any(path.startswith("/media?") for path,*_ in net.calls)
        compare("options",key+".success",result(status,out,err,seen.count("media")),
                result(p.returncode,p.stdout,p.stderr,0))
    for flag in ("--version","-h","--help"):
        net.calls.clear()
        p=subprocess.run([*gateway,flag],stdin=subprocess.DEVNULL,text=True,capture_output=True,timeout=10)
        status,out,err,seen=oracle([flag])
        assert not seen and not net.calls
        compare("options",flag+".success",(status,out,err,seen),(p.returncode,p.stdout,p.stderr,net.calls))

    # These probes are intentionally allowed to disagree. The gate must
    # retain both observations, including an upstream decision to read.
    for name,flags in {
            "delete-list":["--delete-list",host+"/absent","--watch-with-interval","1"],
            "adoption":["-d",host,"--prune-orphans-adopt-existing","--only-print-filenames"],
            "profile":["--auth-only","--mfa-provider","webui","--mfa-no-auto-push"],
            "repeat":["--auth-only","--auth-only"],
            "duplicate-owner":["--auth-only","-u","alice","--auth-only"],
            "nested":["-d",host,"--only-print-filenames","-u","bob","-d",host+"/rust"]}.items():
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*flags]
        p=subprocess.run(cmd,input=net.probes(),text=True,capture_output=True,timeout=10)
        status,out,err,seen=oracle(flags)
        assert before=={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
        effects=[]
        if name=="repeat":
            assert (p.returncode,p.stdout,p.stderr)==(status,out,err)==(0,"","")
            assert len(net.calls)==1 and net.calls[0][1]=="Bearer "+net.secret
            effects.append("alice")
        else:
            assert p.returncode==2 and not net.calls
            if name in ("delete-list","adoption","profile"):
                assert (p.returncode,p.stdout,p.stderr)==(status,out,err)
        compare("options","conflict."+name,(status,out.replace(host,"$DIR"),err,seen),
                (p.returncode,p.stdout,p.stderr,effects))
