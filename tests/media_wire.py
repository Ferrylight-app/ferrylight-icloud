"""Private synthetic signed paths, range faults, restart and output evidence."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import threading
import tempfile

PHOTO_TYPE="public.heic"
SMALL=b"synthetic-content"
VIDEO=bytes(range(256))*(18*4096)+b"last"
BLOCK=1024*1024
DIGEST=hashlib.sha256(VIDEO).hexdigest()
wait, release = threading.Event(),threading.Event()
requests=[]
lookups=[]


def lookup(data, mode, port, marker):
    ids=[row["recordName"] for row in data["records"]]
    lookups.append(ids)
    records=[]
    for key in reversed(ids):
        if mode=="media-partial" and key=="photo-b":
            continue
        if key.startswith("master-"):
            asset=key[7:]
            full=asset=="video"
            name={"video":"film.mov", "bare":"bare", "pair":"pair.HEIC", "alt":"alt.raw"}.get(asset,"same.jpg")
            data_type="com.apple.quicktime-movie" if full else PHOTO_TYPE
            length=len(VIDEO) if full else len(SMALL)
            checksum=DIGEST if full else hashlib.sha256(SMALL).hexdigest()
            if mode=="media-change" and len(lookups)>2:
                checksum="0"*64
            url=f"https://localhost:{port}/media/{asset}?sig={marker}&v={len(lookups)}"
            if mode=="media-foreign":
                url="https://example.invalid/media/path"
            fields={"itemType":{"value":data_type}, "filenameEnc":{"type":"STRING","value":name}}
            for prefix in ["resOriginal","resOriginalAlt","resOriginalVidCompl","resJPEGThumb","resJPEGFull","resJPEGMed","resVidMed","resVidSmall"]:
                fields[prefix+"Res"]={"value":dict(size=length,sha256=checksum,downloadURL=url,fileChecksum="fixture")}
                fields[prefix+"FileType"]={"value":data_type}
            kind="CPLMaster"
        else:
            fields={"masterRef":{"value":{"recordName":"master-"+key}}}
            kind="CPLAsset"
        records.append(dict(recordName=key,recordType=kind,fields=fields))
    return dict(records=records)


def get(handler,mode,marker):
    assert not handler.headers.get("Cookie") and not handler.headers.get("Authorization")
    assert f"sig={marker}" in handler.path
    start,end=map(int,handler.headers["Range"][6:].split("-"))
    requests.append((start,end))
    if mode=="media-stall" and start>=BLOCK:
        wait.set()
        release.wait(12)
        return
    if mode=="media-expire" and start and len(lookups)==2 or mode in ("media-change","media-expired"):
        handler.send_response(403)
        handler.end_headers()
        return
    if mode in ["media-416","media-redirect"]:
        handler.send_response(416 if mode=="media-416" else 302)
        handler.send_header("Location","/steal")
        handler.end_headers()
        return
    blob=VIDEO if "/video?" in handler.path else SMALL
    assert start<=end<len(blob) and end-start<BLOCK
    body=blob[start:end+1]
    if mode=="media-bad":
        body=b"!"*len(body)
    if mode=="media-short":
        body=body[:-1]
    handler.send_response(206)
    handler.send_header("Content-Range",f"bytes {start}-{end}/{len(blob)}")
    handler.send_header("Content-Length",str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def compare(run, mode, root, owner, marker, port):
    def dest(name):
        p=root/("output-"+name)
        p.mkdir(mode=0o700)
        return p
    def args(folder,*keys):
        return ["--media-origin",f"https://localhost:{port}","--media-ip","127.0.0.1","--directory",str(folder),*[x for k in keys for x in ("--download",k)]]
    folder=dest("dups")
    batch=args(folder,"photo-a","photo-b")
    mode("media-ok")
    run(*batch,"--size","not-a-size",code=2)
    run(*batch,"--file-match-policy","overwrite",code=2)
    assert not lookups and not requests
    run(*batch[4:],code=1)
    assert not requests
    run(*batch[:3],"127.0.0.2",*batch[4:],code=1)
    assert not requests
    mode("media-ok")
    names=json.loads(run(*batch))
    assert names==["same.jpg",f"same-{len(SMALL)}.jpg"]
    assert lookups==[["photo-a","photo-b"],["master-photo-a","master-photo-b"]]
    assert all((folder/n).read_bytes()==SMALL for n in names)
    requests.clear()
    assert json.loads(run(*batch))==names and not requests
    (folder/names[0]).write_bytes(b"X"*len(SMALL))
    run(*batch,code=1)
    assert not requests and (folder/names[0]).read_bytes()==b"X"*len(SMALL)
    directory=dest("other")
    (directory/"bare").write_bytes(b"existing")
    bare=json.loads(run(*args(directory,"bare")))[0]
    assert bare==f"bare-{len(SMALL)}" and (directory/"bare").read_bytes()==b"existing"
    pair=json.loads(run(*args(directory,"pair"),"--size","live-original"))[0]
    assert pair=="pair.MOV"
    suffix=json.loads(run(*args(directory,"photo-a"),"--file-match-policy","name-id7"))[0]
    if os.getenv("COMPARE_REFERENCE")=="1":
        from icloudpd.base import add_size_suffix,lp_filename_original
        from pyicloud_ipd.services.photos import apply_file_match_policy,FileMatchPolicy
        assert suffix==apply_file_match_policy(FileMatchPolicy.NAME_ID7,"photo-a")("same.jpg")
        assert pair==lp_filename_original("pair.HEIC")
        for source,target in zip(["bare","same.jpg"],[bare,names[1]]):
            assert add_size_suffix(source,len(SMALL))==target
        print("PASS collision suffix, extensionless and Live filenames against upstream")
    for version in ("alternative","medium","thumb","adjusted","live-medium","live-thumb","live-adjusted"):
        path=dest("v-"+version)
        name,=json.loads(run(*args(path,"alt"),"--size",version))
        assert (path/name).read_bytes()==SMALL
    for name in ("partial","foreign","expired","change","416","short","redirect","bad"):
        mode("media-"+name)
        folder=dest(name)
        run(*args(folder,"photo-a","photo-b"),code=1)
        assert not (folder/"same.jpg").exists()
        if name in ("partial","foreign"):
            assert not requests
        if name=="expired":
            assert len(requests)==2
    mode("media-ok")
    big=dest("big")
    command=[sys.argv[1],"-u",owner,"--test-ca",str(root/"ca"),*args(big,"video")]
    def small_disk():
        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE,(131072,131072))
    failed=subprocess.run(command,capture_output=True,timeout=12,preexec_fn=small_disk)
    assert failed.returncode==1 and not (big/"film.mov").exists() and marker.encode() not in failed.stderr
    mode("media-stall")
    child=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        assert wait.wait(12)
    finally:
        child.kill()
        assert child.communicate(timeout=5)==(b"",b"")
        release.set()
    offset=requests[-1][0]
    assert requests[0][0]==131072 and offset>=BLOCK and not (big/"film.mov").exists()
    mode("media-expire")
    assert json.loads(run(*args(big,"video")))==["film.mov"]
    assert requests[0][0]==requests[1][0]==offset and len(lookups)==4
    assert (big/"film.mov").read_bytes()==VIDEO
    assert not list(big.glob("*.part"))
    assert not any(marker.encode() in p.read_bytes() for p in big.iterdir())
    print("PASS signed HTTPS batch refresh, scoped dedup, disk limit, killed resume and verified video")
