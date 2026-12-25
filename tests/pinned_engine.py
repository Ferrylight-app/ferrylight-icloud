"""Use the pinned CLI engine, replacing the account boundary with an isolated library."""
import contextlib
import io
import logging
import sys
from types import SimpleNamespace
from unittest.mock import patch

import icloudpd.base as engine
import icloudpd.cli as reference
import network as net
from observations import invocation,digest
from requests import Response
from pyicloud_ipd.services.photos import PhotoAsset

JPEG_INPUT=dict(name="asset.JPG",id="asset",utcMillis=500,media=digest(net.blob),album="Trip")


class Album(list):
    @property
    def photos(self): return iter(self)
    def __str__(self):
        return "Trip"


def collection(key="asset",name="asset.JPG",size=len(net.blob),date=500,uti="public.jpeg"):
    fields=dict(itemType=dict(value=uti),filenameEnc=dict(value=name,type="STRING"),
                resOriginalRes=dict(value=dict(size=size,downloadURL="https://example.invalid",fileChecksum="AA==")),
                resOriginalFileType=dict(value=uti))
    photo=PhotoAsset(dict(recordName=key,fields=fields),dict(recordName="photo",fields={"assetDate":{"value":date}}))
    return Album([photo])


def oracle(flags,user="-u",owner="alice",fixture=JPEG_INPUT,failure=None,photo=None,deleted=False,expired=False,media_bytes=net.blob):
    verbosity=[] if "--log-level" in flags else ["--log-level","error"]
    argv=["icloudpd",*verbosity,user,owner,*flags]
    trial=invocation(argv,fixture)
    seen=[]
    def media(url,headers,stream):
        assert url=="https://example.invalid" and headers=={"Range":"bytes=0-"} and stream
        seen.append("media")
        reply=Response()
        reply.status_code=200
        reply._content=media_bytes
        reply._content_consumed=True
        reply.headers["Content-Length"]=str(len(media_bytes))
        return reply
    def login(*args):
        seen.append(args[5])
        if expired:
            args[6]()
            raise engine.PyiCloudFailedLoginException("expired")
        if failure:
            failure(seen)
        items=collection(**(photo or {}))
        album=Album() if deleted else items
        library=SimpleNamespace(zone_id={"zoneName":"PrimarySync"},library_type="private",albums={"Trip":album},hidden=Album(),all=album,ensure_indexing_checked=lambda:seen.append("index"),
                                indexing_state_ignored=False,indexing_check_failed_on_missing_index=False)
        if "--auto-delete" in flags: library.albums["Recently Deleted"]=items if deleted else Album()
        shared={}
        if "--prune-orphans" in flags:
            shared["SharedSync-one"]=SimpleNamespace(**dict(vars(library),library_type="shared",zone_id={"zoneName":"SharedSync-one"}))
        return SimpleNamespace(photos=SimpleNamespace(session=SimpleNamespace(get=media),private_libraries={"PrimarySync":library},shared_libraries=shared))
    # basicConfig binds the first stdout handler for the process lifetime.
    # Give every invocation its own handlers so earlier redirected streams
    # cannot swallow diagnostics or change tqdm's choice of output stream.
    with patch.object(logging.root,"handlers",[]), \
         patch.object(logging.getLogger("icloudpd"),"handlers",[]), \
         patch.object(engine,"serve_app",return_value=None), \
         patch.object(engine,"authenticator",side_effect=login), \
         patch("socket.socket.connect",side_effect=AssertionError("unexpected network")), \
         patch("socket.getaddrinfo",side_effect=AssertionError("unexpected DNS")), \
         patch.object(sys,"argv",argv), \
         contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            code=reference.cli()
        except KeyboardInterrupt:
            code=130
        except SystemExit as error:
            code=error.code
    return code,out.getvalue(),err.getvalue(),seen,trial
