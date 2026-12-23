"""Use the pinned CLI engine, replacing the account boundary with an isolated library."""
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
    for flags in cases:
        net.calls.clear()
        cmd=[sys.argv[1],"--allow-loopback","--session",str(root/"session"),"-u","alice",*flags]
        p=subprocess.run(cmd,input=net.probes(),text=True,capture_output=True,timeout=10)
        status,out,err,seen=oracle(flags)
        assert (status,out,err)==(p.returncode,p.stdout,p.stderr)==(0,out,""),(flags,status,out,err,seen)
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
        cmd=[sys.argv[1],"--allow-loopback","--session",str(root/"session"),"-u","alice",*download("rust")]
        p=subprocess.run(cmd,input=net.probes(),text=True,capture_output=True,timeout=10)
        status,out,err,seen=oracle(download("reference"))
        assert (status,out,err)==(p.returncode,p.stdout,p.stderr)==(0,"","")
        assert seen==["alice","index"]+([] if n else ["media"])
        assert [r for path,_,r in net.calls if path.startswith("/media?")]==([] if n else ["bytes=0-","bytes=9000-"])
        for folder in ("rust","reference"):
            entries={p.name for p in (root/folder).iterdir()}
            assert entries==({"asset.JPG","ferrylight.scope"} if folder=="rust" else {"asset.JPG"}),entries
            assert (root/folder/"asset.JPG").read_bytes()==net.blob
    assert len(cases)==36
    print("PASS pinned CLI engine streams, status, indexing, media, disk and restart")
