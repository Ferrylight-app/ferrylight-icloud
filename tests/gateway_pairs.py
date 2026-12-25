"""Fresh isolated option pairs. Only transport, vault and owner selectors differ."""
import base64
import json
import os
import secrets
import re
import socket
import select
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path

from option_effects import experiments
from option_matrix import digest,network

PIN="7c6eb78437be996e15adb8716e23d187387dc518"


def fingerprint(value):
    return digest(json.dumps(value,sort_keys=True,separators=(",",":")).encode())


VARIANTS={
    "leap":(951825896010,20700,"café <&> 🐋","first & second"),
    "winter":(1700000000123,-18000,"winter > summer","test 42"),
}


def payload(mode):
    if mode not in VARIANTS:
        return network.JPEG
    # A JPEG comment, one source without APP0, one with an alternate
    # standard JFIF version. Keep the image stream independently decodable.
    jpeg=network.JPEG
    assert jpeg[2:4]==b"\xff\xe0"
    end=4+int.from_bytes(jpeg[4:6],"big")
    header=jpeg[:2] if mode=="leap" else jpeg[:12]+b"\x01"+jpeg[13:end]
    return header+b"\xff\xfe"+(len(mode)+2).to_bytes(2,"big")+mode.encode()+jpeg[end:]


def variants():
    for mode in VARIANTS:
        for flag in ("--set-exif-datetime","--xmp-sidecar","--xmp-sidecar-only"):
            yield mode,["--directory","out","--folder-structure","none"],[flag]


def fixture(mode,flag):
    blob=payload(mode)
    movies="com.apple.quicktime-movie"
    uti=dict(video=movies,live="public.heic").get(mode,"public.jpeg")
    zone="SharedSync" if mode=="secondary" else "PrimarySync"
    items=[]
    for key in ([] if mode=="secondary" else ["asset","second"] if mode in ("two","subset") else ["asset"]):
        def resource():
            return dict(value=dict(size=len(blob),sha256=digest(blob)))
        ext=dict(live="HEIC",video="MOV").get(mode,"JPG")
        master=dict(filenameEnc=dict(type="STRING",value=key+"."+ext),resOriginalRes=resource(),
                    resOriginalFileType=dict(value=uti),itemType=dict(value=uti))
        if mode=="live":
            for k in ("resOriginalVidCompl","resVidMed"):
                master[k+"Res"]=resource()
                master[k+"FileType"]=dict(value=movies)
        if mode=="raw":
            master.update(resOriginalAltRes=resource(),resOriginalAltFileType=dict(value="com.adobe.raw-image"))
        asset=dict(assetDate=dict(value=500))
        if mode in VARIANTS:
            ms,offset,title,description=VARIANTS[mode]
            asset.update(assetDate=dict(value=ms),timeZoneOffset=dict(value=offset),isFavorite=dict(value=1),
                         captionEnc=dict(value=base64.b64encode(title.encode()).decode()),
                         extendedDescEnc=dict(value=base64.b64encode(description.encode()).decode()))
        if mode=="screen": asset["assetSubtypeV2"]=dict(value="3")
        items.append(dict(id=key,master=master,asset=asset,kind="video" if mode=="video" else "image"))
    albums=[]
    if mode in ("live","subset"):
        albums.append(dict(id="album",kind="album",name="Trip" if mode=="live" else "Park",
                           members={"live":["asset"],"subset":["second"]}[mode]))
    primary=[dict(id="album",kind="album",name="Trip",members=[])] if mode=="secondary" else None
    return dict(zone=zone,primary=primary,indexed=mode!="indexing",items=items,albums=albums,
                initial=["out/asset.JPG"] if mode=="two" else [],media=digest(blob))


def serve_gateway(request):
    f=request.server.fixture
    path=request.path
    if path=="/libraries":
        libraries=[dict(zone=f["zone"],indexed=f["indexed"])]
        if f["primary"] is not None: libraries.insert(0,dict(zone="PrimarySync",indexed=True))
        return request.send(200,dict(libraries=libraries))
    if f["primary"] is not None and path.startswith("/pages?zone=PrimarySync"):
        return request.send(200,dict(zone="PrimarySync",status=200,changes=[],albums=f["primary"],token="t1"))
    if path.startswith("/pages?zone="+f["zone"]):
        more=path.endswith("&cursor=second")
        page=dict(zone=f["zone"],status=200,changes=[] if more else f["items"],albums=[] if more else f["albums"])
        if more: page.update(cursor="second",token="t1")
        else: page.update(next="second")
        return request.send(200,page)
    return request.send(404)


class Upstream(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def serve(self):
        f=self.server.fixture
        data=json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        op=self.path.rsplit("/",1)[-1]
        if op=="validate":
            value=dict(dsInfo=dict(dsid="123",hsaVersion=2,hasICloudQualifyingDevice=True),hsaTrustedBrowser=True,
                       hsaChallengeRequired=False,webservices=dict(ckdatabasews=dict(url="https://peer.invalid")))
        elif op=="list":
            shared="/shared/" in self.path
            op="shared" if shared else "private"
            zone=f["zone"] if shared else "PrimarySync"
            value=dict(zones=[dict(zoneID=dict(zoneName=zone))] if not shared or f["primary"] is not None else [])
        elif op in ("batch","query"):
            q=data["batch"][0]["query"] if op=="batch" else data["query"]
            kind=q["recordType"]
            members="Relation" in kind
            items=[v for v in f["items"] if not members or v["id"] in f["albums"][0]["members"]]
            if op=="batch":
                value=dict(batch=[dict(records=[dict(fields=dict(itemCount=dict(value=len(items))))])])
            else:
                rows=[]
                if kind=="CheckIndexingState":
                    if hasattr(self.server,"state"):f["indexed"]=self.server.state()
                    op="ready" if f["indexed"] else "indexing"
                    rows=[dict(recordType=kind,fields=dict(state=dict(value=None if f["indexed"] is None else "FINISHED" if f["indexed"] else "RUNNING")))]
                elif kind=="CPLAlbumByPositionLive":
                    op="albums"
                    rows=[dict(recordName=a["id"],fields=dict(albumNameEnc=dict(value=base64.b64encode(a["name"].encode()).decode()))) for a in (f["primary"] or f["albums"])]
                elif kind.startswith("CPLAssetAndMaster") or members:
                    op="members" if members else "all"
                    offset=q["filterBy"][0]["fieldValue"]["value"]
                    for item in items[offset:]:
                        fields=json.loads(json.dumps(item["master"]))
                        for k,v in fields.items():
                            if k.endswith("Res"):
                                v["value"].update(downloadURL="https://peer.invalid/media",fileChecksum="AA==")
                        key=item["id"]
                        rows.extend([dict(recordName=key,recordType="CPLMaster",fields=fields),
                                     dict(recordName="p"+key,recordChangeTag="1",recordType="CPLAsset",
                                          fields=dict(item["asset"],masterRef=dict(value=dict(recordName=key))))])
                    op+="/"+str(len(rows)//2)
                else:
                    op="unknown-query"
                value=dict(records=rows)
        elif op=="media":
            value=self.server.payload
        else:
            op="unknown"
            value={}
        self.server.calls.append(op)
        raw=value if isinstance(value,bytes) else json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/octet-stream" if op=="media" else "application/json")
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET=do_POST=serve


def manifest(root,mode):
    rows=[]
    for name in ("out","route"):
        for path in sorted((root/name).rglob("*")):
            assert not path.is_symlink()
            if path.is_file():
                raw=path.read_bytes()
                if path.suffix==".xmp":
                    from xml.etree import ElementTree
                    ElementTree.fromstring(raw)
                elif raw!=payload(mode):
                    from datetime import datetime,timezone
                    when=datetime.fromtimestamp(VARIANTS.get(mode,(500,))[0]/1000,timezone.utc)
                    assert b"Exif\0\0" in raw and raw.count(when.strftime("%Y:%m:%d %H:%M:%S").encode())==3
                rows.append([str(path.relative_to(root)),digest(raw)])
    return rows


def scenarios():
    # Keep the older fallback-name tests. With named media select an actual
    # basename and the non-default Live policy, so both toggles have an effect.
    for mode,base,extra in experiments():
        if extra[0]=="--exclude-filename": extra=[extra[0],"*.HEIC"]
        if extra[0]=="--live-photo-mov-filename-policy": extra=[extra[0],"original"]
        yield mode,base,extra


def script_hash():
    return fingerprint([digest(Path(__file__).with_name(k).read_bytes()) for k in
                        ("option_peer.py","option_matrix.py","stream_capture.py","network.py","gateway_pairs.py","option_effects.py","edge_trials.py")])


def bind(report,flag,side,row):
    return fingerprint([{k:v for k,v in report.items() if k not in ("cases","variants","edges")},flag,side,
                        {k:v for k,v in row.items() if k!="seal"}])


def trial(root,server,mode,flag,args,launcher,session,sink):
    data=fixture(mode,flag)
    server.fixture=data
    server.payload=payload(mode)
    if launcher: network.blob=server.payload
    for name in ("out","route"):
        (root/name).mkdir(mode=0o700)
    for path in data["initial"]: (root/path).write_bytes(network.JPEG)
    before=manifest(root,mode)
    server.calls=[]
    env=dict(PATH="/usr/bin:/bin",TZ="UTC",LC_ALL="C.UTF-8",HOME=str(root),PYTHONDONTWRITEBYTECODE="1")
    if launcher:
        network.calls.clear()
        cmd=[launcher,"gateway","--allow-loopback","--session",session]
        stdin=network.probes().encode()
    else:
        (root/".pyicloud").mkdir(mode=0o700)
        (root/".pyicloud/alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
        env.update(PYTHONPATH=os.environ["PYTHONPATH"],PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")
        cmd=[sys.executable,"-B",Path(__file__).with_name("option_peer.py").resolve(),str(server.server_port),str(sink.getsockname()[1])]
        stdin=b""
    argv=["-u","alice",*args]
    p=subprocess.run(cmd+argv,cwd=root,env=env,input=stdin,capture_output=True,timeout=100)
    import stream_capture
    ident=secrets.token_hex(16)
    stream_capture.record("gateway",[ident,flag,fingerprint([data,argv])],p.returncode,p.stdout,p.stderr)
    assert all(v.encode() not in p.stdout+p.stderr for v in (network.secret,network.second))
    if launcher:
        for path,auth,span in network.calls:
            assert auth=="Bearer "+network.secret
            server.calls.append([path.partition("?")[0],span])
    files=manifest(root,mode)
    assert not select.select([sink],[],[],0)[0] and not (root/"seen").exists()
    assert {x.name for x in root.iterdir()}<={"out","route",".pyicloud"}
    assert "unknown" not in server.calls and "unknown-query" not in server.calls
    # Persist only safe, relative filename lines and hashes of both raw channels.
    paths=[]
    if "--only-print-filenames" in args:
        for line in p.stdout.decode().splitlines():
            assert re.fullmatch(r"(?:out|route)/(?:1970/01/01/)?(?:asset|second)[A-Za-z0-9._-]*",line)
            paths.append(line)
    print("Paired",flag,len(args),p.returncode,len(server.calls),len(paths),len(files),flush=True)
    return dict(id=ident,argv=argv,input=fingerprint([data,argv]),before=before,
                status=p.returncode,signal=max(0,-p.returncode),out=digest(p.stdout),err=digest(p.stderr),
                server=server.calls,files=files,paths=paths,mail=[])


def collect(launcher=None):
    from contextlib import ExitStack
    with ExitStack() as stack:
        if launcher:
            session=Path(stack.enter_context(network.run()))/"session"
            network.blob=network.JPEG
            server=network.server
            server.paired=serve_gateway
        else:
            session=None
            server=stack.enter_context(ThreadingHTTPServer(("127.0.0.1",0),Upstream))
            threading.Thread(target=server.serve_forever,daemon=True).start()
            stack.callback(server.shutdown)
        sink=stack.enter_context(socket.socket())
        sink.bind(("127.0.0.1",0))
        sink.listen()
        pairs={}
        report=dict(revision=os.environ["EXPECTED_SHA"],run=os.environ["GITHUB_RUN_ID"],
                    attempt=os.environ["GITHUB_RUN_ATTEMPT"],adapter=script_hash(),cases=pairs,variants={})
        if launcher:
            archive=digest(Path(os.environ["FL_ARCHIVE"]).read_bytes())
            report.update(archive=archive)
            for role in ("download","fetch","cloud"):
                binary=launcher.with_name("ferrylight-"+role)
                before=digest(binary.read_bytes())
                proc=subprocess.run([binary,"--package-id"],stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
                assert proc.returncode==0 and not proc.stderr and proc.stdout==f"fl-role-v1-ferrylight-{role} fl-package-v1-{archive}\n".encode()
                report[role]=before
        else:
            assert os.environ["OPTION_SOURCE"]==PIN
            report["program"]=PIN
        for mode,base,extra in [*scenarios(),*variants()]:
            flag=extra[0]
            if mode in VARIANTS:
                pairs=report["variants"]
                flag=mode+flag
            pairs[flag]=[]
            for args in (base,base+extra):
                with tempfile.TemporaryDirectory() as work:
                    row=trial(Path(work),server,mode,flag,args,launcher,session,sink)
                    row["seal"]=bind(report,flag,len(pairs[flag]),row)
                    pairs[flag].append(row)
        if launcher:
            for role in ("download","fetch","cloud"):
                assert report[role]==digest(launcher.with_name("ferrylight-"+role).read_bytes())
        import edge_trials
        report["edges"]=edge_trials.collect(launcher)
        return report
