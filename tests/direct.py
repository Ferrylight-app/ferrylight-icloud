"""Fresh HTTPS peer and disposable Secret Service for the installed direct client."""
import base64
import hashlib
import http.client
import contextlib
import re
import time
import shutil
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import pty
import select
import termios
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import uuid

android = sys.argv[1]=="--emulator"
if not __debug__ or not android and os.getenv("FERRYLIGHT_TEST_VAULT") != "disposable":
    sys.exit("Requires disposable Secret Service")
exe = Path(sys.argv[1]).resolve()
sys.path.extend(map(str, Path(os.environ["FL_SRP_WHEELS"]).glob("*.whl")))
from srp import _pysrp as srp

srp.rfc5054_enable()
srp.no_username_in_x()
rnd = lambda: secrets.token_hex(16)
sha = lambda data: hashlib.sha256(data).hexdigest()
user, password, code = rnd()+"@example.invalid", rnd(), str(secrets.randbelow(900000)+100000)
owner, other = str(secrets.randbits(62)), str(2**62 + secrets.randbits(61))
zone, record, tag = "PrimarySync", rnd(), rnd()
scope=dict(zoneName=zone,zoneType="REGULAR_CUSTOM_ZONE")
master,asset,album,person,face,trash,removed=[rnd() for _ in range(7)]
restored=False
photos="p99-photosupload.icloud.com"
gap,subject=rnd(),rnd()
merged,extra,retired,next_page=[rnd() for _ in range(4)]
flags=dict(isHidden=0,isDeleted=0)
versions=[tag,rnd(),rnd(),rnd()]
tokens=[rnd() for _ in range(9)]
def revision():
    return sum(row[0] in flag_cases for row in writes)
flag_cases=set()
ref_subjects={kind:(rnd(),rnd(),rnd()) for kind in ("missing","changed")}
ref_applied=set()
ref_alias=rnd()
folder,memory,person_label,album_cursor=rnd(),rnd(),rnd(),rnd()
memory_asset=str(uuid.uuid4())
memory_person=str(uuid.uuid4())
encode=lambda s:base64.b64encode(s.encode()).decode()
big_size=(1<<31)+65537
started=threading.Event()
release=threading.Event()
streamed=[]
registrations=[]
audit_events=[]
index_checks=[]
readbacks=[]
def file_sha(path):
    with path.open("rb") as file:
        h=hashlib.sha256()
        while chunk:=file.read(262144):
            h.update(chunk)
        return h.hexdigest()
created,subfolder,second,third=[rnd() for _ in range(4)]
relation=record+"-IN-"+created
links={}
edits=[]
pet,pet_face,unassigned=rnd(),rnd(),rnd()
changed_cursor=rnd()
collections=[]
live_events=[]
safety=[]
policies=False
kept={"trash":False,"writes":0}
mark,terminal_token=rnd(),rnd()
def document(action):
    row=[case,action,kept["writes"]]
    for pattern in ("pair.jpg","pair.jpg.mov",".hold-*.still",".hold-*.movie"):
        files_here=list(root.glob(pattern))
        assert len(files_here)<=1
        row.append(file_sha(files_here[0]) if files_here else None)
    safety.append(row)
smart_types={"ALL":"CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted","HIDDEN":"CPLAssetAndMasterHiddenByAssetDate",
             "DELETED":"CPLAssetAndMasterDeletedByExpungedDate","BURST":"CPLBurstStackAssetAndMasterByAssetDate"}
def witness(kind,expected,actual):
    def seal(data):
        return sha(json.dumps([case,kind,data],sort_keys=True,separators=(",",":")).encode())
    collections.append([case,kind,seal(expected),seal(actual)])
    assert expected==actual,kind
observed=[]
sensitive=set()
vectors=[]

def guard(raw):
    for value in (raw,raw.hex().encode(),base64.b64encode(raw)):
        sensitive.add(value)

def confidential(raw):
    assert not any(token in raw for token in sensitive), "credential exposure"

shared=["SharedSync-"+rnd(),rnd()]
label,prior=rnd(),rnd()
writes=[]
ranges=[]
album_state={"name":prior,"tag":tag}
video=b"\x00\x00\x00\x14ftypqt  "+secrets.token_bytes(138000)

def entry(name,kind,**fields):
    return dict(zoneID=scope,recordName=name,recordType=kind,recordChangeTag=tag,
                fields={k:{"value":v} for k,v in fields.items()})

samples={k:(rnd(),rnd(),secrets.token_bytes(n)) for k,n in (("heic",1501),("live",3025),("video",2048))}
payload = secrets.token_bytes(137957)
events, cases, files, errors = [], [], [], []
validations=[]
auth = "idmsa.apple.com"
setup = "setup.icloud.com"
cloud = "p99-ckdatabasews.icloud.com"
cdn = "p99-icloud.icloud-content.com"
token, cookie, trust, flow = rnd(), rnd(), rnd(), rnd()
used = secrets.randbelow(10000)


mobile_model = None

# Disposable private zones leave the shared PrimarySync cursor sequence intact.
initial_traces=[]
modify_log=[]
cursor_markers=set()

def check_changes(reply):
    # Catalog checkpoints carry reset without an asset map. A failed
    # verification can reach the delta stage before publishing either field.
    if "reset" in reply:
        assert type(reply["reset"]) is bool
    if reply.get("ok") is True:
        if reply.get("stage") in ("delta","live-check"):
            assert "changes" in reply
        elif reply.get("stage") in ("catalog","catalog-changes","albums","people"):
            assert "reset" in reply and "changes" not in reply
    if "changes" not in reply:
        return
    assert "reset" in reply and type(reply["changes"]) is dict
    for change in reply["changes"].values():
        if change is not None:  # removed asset
            assert type(change) is dict and set(change)=={"tag","favorite","hidden","trash"}
            assert type(change["tag"]) is str and change["tag"]
            assert all(type(change[k]) is bool for k in ("favorite","hidden","trash"))


def check_cursors(raw):
    assert not any(marker in raw for marker in cursor_markers), "cursor exposure"


def mobile_output(raw):
    check_cursors(raw)
    confidential(raw)


def check_controls():
    change=dict(tag="sample",favorite=False,hidden=False,trash=True)
    for field in ("favorite","hidden","trash"):
        for n in (0,1):
            try:
                check_changes(dict(changes={"sample":{**change,field:n}},reset=False))
            except AssertionError:
                continue
            raise RuntimeError("numeric change flag accepted")
    check_changes(dict(ok=True,stage="plan"))
    check_changes(dict(ok=False,stage="delta"))
    bad=[dict(changes={}),dict(changes=None,reset=False)]
    for stage in ("catalog","catalog-changes","albums","people"):
        check_changes(dict(ok=True,stage=stage,reset=False))
        bad.extend([dict(ok=True,stage=stage),dict(ok=True,stage=stage,reset=False,changes={})])
    for stage in ("delta","live-check"):
        check_changes(dict(ok=True,stage=stage,reset=False,changes={}))
        check_changes(dict(ok=True,stage=stage,reset=True,changes={"removed":None,"kept":change}))
        bad.extend([dict(ok=True,stage=stage),dict(ok=True,stage=stage,reset=False)])
    for value in (0,1,0.0,1.0,None,"false",[],{}):
        bad.extend([dict(reset=value),dict(changes={},reset=value)])
    for reply in bad:
        try:
            check_changes(reply)
        except AssertionError:
            continue
        raise RuntimeError("invalid change envelope accepted")
    # Use the same callback as the separate mobile observer. Never log a token.
    assert len(cursor_markers)==18
    for marker in cursor_markers:
        try:
            mobile_output(b"prefix"+marker+b"suffix")
        except AssertionError as error:
            assert error.args==("cursor exposure",)
            continue
        raise RuntimeError("mobile cursor exposure missed")


initial_state={}

def initial_peer(peer,path,data):
    name=mode.removeprefix("initial-trash-")
    z=initial_state["zone"]
    applied=initial_state["applied"]
    def photo(link):
        applied=initial_state["applied"]
        r=entry(subject,"CPLAsset",isHidden=0,isDeleted=int(applied),isExpunged=0)
        r.update(zoneID=z,recordChangeTag=tag+"x" if applied else tag)
        if link!="missing":
            r["fields"]["masterRef"]=dict(value=dict(recordName=master if link=="changed" else record))
        return r
    if path.endswith("/changes/zone"):
        req,=data["zones"]
        assert req["zoneID"]==z and req["reverse"] is False and req["desiredRecordTypes"]==["CPLAsset"]
        keys=req["desiredKeys"]
        if not applied:
            assert "syncToken" not in req and keys==["isExpunged","masterRef"]
            links={"missing":["missing"],"changed":["changed"],"first":["changed","same"],
                   "last":["same","changed"],"duplicate":["same","same"],"absent":[]}.get(name,["same"])
            rows=[photo(link) for link in links]
            for row in rows:
                row["fields"]={k:v for k,v in row["fields"].items() if k in keys}
            initial_state["read"]=True
            token=initial_state["start"]
        else:
            assert keys==["isExpunged"]
            token=initial_state["end"]
            replay=name=="reopen"
            assert req["syncToken"]==(token if replay else initial_state["start"])
            rows=[] if replay else [photo("same")]
            for row in rows:
                row["fields"]={"isExpunged":dict(value=0)}
        shape=[]
        for row in rows:
            assert row["recordName"]==subject and row["recordChangeTag"]==(tag+"x" if applied else tag)
            link=row["fields"].get("masterRef",{}).get("value",{}).get("recordName")
            shape.append({None:"missing",record:"same",master:"changed"}[link])
        initial_traces.append([case,keys,shape])
        return peer.send(200,dict(zones=[dict(zoneID=z,records=rows,syncToken=token,moreComing=False)]))
    assert data["zoneID"]==z
    if path.endswith("/records/modify"):
        assert not applied and initial_state["read"] and name in ("same","duplicate","absent")
        op,=data["operations"]
        assert data["atomic"] is True and op==dict(operationType="update",record=dict(recordName=subject,
            recordType="CPLAsset",recordChangeTag=tag,fields={"isDeleted":{"value":1}}))
        initial_state["applied"]=True
        writes.append([case,"CPLAsset","isDeleted",1])
        peer.ticket[2]+=1
    else:
        assert path.endswith("/records/lookup") and data["records"]==[dict(recordName=subject)]
    link=name[7:] if initial_state["read"] and name.startswith("lookup-") else "same"
    return peer.send(200,dict(records=[photo(link)]))


class Peer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, value=None, **headers):
        raw = value if isinstance(value, bytes) else json.dumps(value or {}).encode()
        events.append([case, self.command, self.headers["Host"], self.path.split("?")[0], status])
        self.send_response(status)
        for key, val in headers.items():
            self.send_header(key, val)
        cut=(mode=="probe-cut" or mobile_model is not None and mobile_model["case"]=="cut") and self.path.split("?")[0].endswith("/query")
        cut=cut or (status==409 and mode=="policy-pair-partial" and getattr(self.server.pair,"conflict_cut",False))
        cut=cut or (mode in ("policy-pair-lost","policy-pair-lost-active") and self.path.split("?")[0].endswith("/modify"))
        self.send_header("Content-Length", str(len(raw)+int(cut)))
        if cut:
            self.close_connection=True
        # Both endpoints deliberately offer bytes the client must reject on
        # headers. Capture this before the next subprocess can change mode.
        reject_body = (mode=="bad-range" or
                       (mode=="face-denied-body" and self.command=="GET" and
                        self.path.split("?")[0]=="/face" and status==403))
        self.end_headers()
        try:
            self.wfile.write(raw)
            if self.ticket is not None and not cut and status != 500:
                self.ticket[3]+=1  # Server write finished, not proof of receipt.
        except (BrokenPipeError,ConnectionResetError,ssl.SSLEOFError):
            if not reject_body:
                raise

    def serve(self):
        global token, cookie, trust, flow, verifier, trusted, favorite, restored, old_trust
        host = self.headers["Host"]
        china=host in (auth+".cn",setup+".cn")
        if china:
            assert self.headers["Origin"]=="https://www.icloud.com.cn"
            assert self.headers["Referer"]=="https://www.icloud.com.cn/"
            if host==auth+".cn":
                assert self.headers["X-Apple-OAuth-Redirect-URI"]=="https://www.icloud.com.cn"
            host=host[:-3]
        path = self.path.split("?")[0]
        if path.endswith("/validate"):
            validations.append((case,time.monotonic_ns()))
            if mode.startswith("policy-pair"):
                self.server.approvals.request()
        if host==cdn and self.command=="POST" and mode in ("abort","big"):
            assert self.path=="/upload?sig="+flow and not self.headers.get("Cookie") and not self.headers.get("Authorization")
            amount=int(self.headers["Content-Length"])
            if mode=="abort":
                assert amount==len(jpeg) and self.rfile.read(32768)==jpeg[:32768]
                events.append([case,"POST",cdn,path,None])
                started.set()
                assert release.wait(20)
                self.close_connection=True
                return
            assert amount==big_size
            left=amount
            h=hashlib.sha256()
            while left:
                chunk=self.rfile.read(min(262144,left))
                assert chunk
                h.update(chunk)
                left-=len(chunk)
            streamed.append([case,amount,h.hexdigest()])
            assert h.hexdigest()==big_hash
            return self.send(200,{"singleFile":dict(size=amount,receipt=flow,fileChecksum=h.hexdigest())})
        if host==cdn and self.command=="POST" and mode=="interrupted-upload" and not interrupted:
            assert self.path=="/upload?sig="+flow and not self.headers.get("Cookie")
            assert int(self.headers["Content-Length"])==len(jpeg)
            prefix=self.rfile.read(32768)
            assert prefix==jpeg[:32768]
            interrupted.append([case,len(prefix),sha(prefix)])
            events.append([case,"POST",cdn,path,None])
            self.close_connection=True
            return
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        confidential(body+bytes(self.headers))
        assert password.encode() not in body
        data = json.loads(body or b"null") if host!=cdn else None
        if host==cloud and path.endswith("/records/modify") and mobile_model is None and not mode.startswith("policy-pair"):
            for op in data["operations"]:
                for key,field in op["record"]["fields"].items():
                    if key in ("isDeleted","isHidden","isFavorite"):
                        assert type(field["value"]) is int
        if mode == "policy-pair-race":
            return self.server.pair.route(self, host, path, data, entry, setup, cdn, photos)
        if mobile_model is not None and host!=auth and not path.endswith(("/accountLogin","/validate")):
            from mobile_dataset import respond
            if host == cdn:
                assert not self.headers.get("Cookie") and not self.headers.get("Authorization")
            else:
                assert host in (setup,"p00-setup.icloud.com",cloud,photos)
                assert self.headers["Cookie"]=="X-APPLE-WEBAUTH-TOKEN="+cookie
            status,value=respond(mobile_model,mobile_state,path,body if host==cdn else data,bool(self.headers.get("Range")))
            headers={"Content-Range":f"bytes 0-{len(value)-1}/{len(value)}"} if status==206 else {}
            return self.send(status,value,**headers)
        if host == auth:
            assert path.startswith("/appleauth/auth/") and not self.headers.get("Cookie")
            assert self.headers["X-Apple-Frame-Id"] == self.headers["X-Apple-OAuth-State"]
            if path.endswith("/signin/init"):
                if mode == "rate":
                    return self.send(429)
                if mode == "redirect":
                    return self.send(307, Location="https://127.0.0.1/forbidden")
                assert data["accountName"] == user and data["protocols"] == ["s2k","s2k_fo"]
                old_trust=trust
                flow, token, trust, trusted = rnd(), rnd(), rnd(), False
                if mode=="trusted-again":
                    trust=old_trust
                salt = secrets.token_bytes(16)
                digest = hashlib.sha256(b"-" if mode=="literal" else password.encode())
                selected = protocol if mode=="vector" else ("s2k_fo" if mode=="sms" else "s2k")
                rounds = count if mode=="vector" else 12000
                material = digest.hexdigest().encode() if selected == "s2k_fo" else digest.digest()
                key = hashlib.pbkdf2_hmac("sha256", material, salt, rounds, 32)
                for marker in (password.encode(),digest.digest(),material,key):
                    guard(marker)
                if mode=="vector":
                    vectors.append([case,selected,rounds,password.isascii()])
                n,g = srp.get_ng(srp.NG_2048, None, None)
                v = srp.long_to_bytes(pow(g, srp.gen_x(hashlib.sha256, salt, user, key), n))
                verifier = srp.Verifier(user, salt, v, base64.b64decode(data["a"]), srp.SHA256, srp.NG_2048)
                return self.send(200, dict(salt=base64.b64encode(salt).decode(), c=flow, iteration=rounds,
                    b=base64.b64encode(verifier.get_challenge()[1]).decode(),
                    protocol=selected), scnt=flow, **{"X-Apple-ID-Session-Id":flow})
            assert self.headers["scnt"] == self.headers["X-Apple-ID-Session-Id"] == flow
            if path.endswith("/signin/complete"):
                assert data["c"] == flow and data["accountName"] == user and data["trustTokens"]==([old_trust] if mode in ("rechallenge","trusted-again") else [])
                if verifier.verify_session(base64.b64decode(data["m1"])) != base64.b64decode(data["m2"]):
                    return self.send(401)
                trusted = mode in ("trusted","vector","trusted-again")
                return self.send(200 if trusted else 409, **{"X-Apple-ID-Account-Country":"US","X-Apple-Session-Token":token})
            if path.endswith("/2sv/trust"):
                if mode == "deny" or android and not any(e[3].endswith("/2sv/trust") for e in events):
                    return self.send(403)
                trusted = mode != "pending"
                return self.send(200, **{"X-Apple-TwoSV-Trust-Token":trust})
            if mode == "sms":
                assert data["phoneNumber"] == {"id": 2} and data["mode"] == "sms"
            if self.command == "PUT":
                return self.send(200)
            if data["securityCode"]["code"] != code:
                return self.send(401)
            if mode == "expired":
                return self.send(200, {"securityCode":{"valid":False}})
            return self.send(409 if mode == "sms" else 200, {"securityCode":{"valid":True}})

        if host == cdn:
            assert not self.headers.get("Cookie") and not self.headers.get("Authorization")
            if mode.startswith("policy-pair"):
                from policy_pairs import MEDIA,MOVIE
                assert self.path==path+"?sig="+flow and self.command=="GET"
                return self.send(200,MOVIE if path=="/motion" else self.server.pair.media[path[1:]])
            if self.command=="POST" and mode.startswith("dual-"):
                slot=slot_ids[len(slots)]
                assert self.path=="/upload?sig="+slot and body==(jpeg if not slots else video)
                slots[slot]=sha(body)
                live_events.append([case,"part",sha(body)])
                return self.send(200,{"singleFile":dict(size=len(body),receipt=slot,fileChecksum=sha(body))})
            if self.command=="POST":
                assert self.path=="/upload?sig="+flow and body==jpeg
                received.append(sha(body))
                return self.send(200, {"singleFile":dict(size=len(body),receipt=flow,fileChecksum=received[-1])})
            if mode.startswith("probe-") and path[1:] in samples:
                data=samples[path[1:]][2]
                assert self.path==path+"?sig="+flow and self.headers["Range"]=="bytes=1024-2047"
                start=1025 if mode=="probe-offset" else 1024
                return self.send(206,data[1024:2048],**{"Content-Range":f"bytes {start}-{min(2047,len(data)-1)}/{len(data)}"})
            if path=="/thumb":
                assert self.path=="/thumb?sig="+flow
                if "Range" in self.headers:
                    assert self.headers["Range"]=="bytes=0-1023"
                    data=thumb_bytes[:1024]
                    if mode=="probe-ignore":
                        return self.send(200,data)
                    start=int(mode=="probe-range")
                    return self.send(206,bytes(len(data)) if mode=="probe-prefix" else data,
                        **{"Content-Range":f"bytes {start}-{len(data)-1}/{len(thumb_bytes)}"})
                return self.send(200,thumb_bytes if mode!="probe-bad" else bytes(len(thumb_bytes)))
            if path=="/still":
                assert mode=="probe-batch" and self.path=="/still?sig="+flow
                readbacks.append([case,sha("".join(earlier).encode()),sha(still)])
                return self.send(200,still)
            if path=="/readback":
                assert self.path=="/readback?sig="+flow
                if not mode.startswith("dual-"):
                    readbacks.append([case,sha((master+asset).encode()),big_hash if mode=="big" else sha(jpeg[::-1] if mode=="bad-original" else jpeg)])
                if mode=="big":
                    events.append([case,"GET",cdn,path,200])
                    self.send_response(200)
                    self.send_header("Content-Length",str(big_size))
                    self.end_headers()
                    self.wfile.write(big_head)
                    remaining=big_size-len(big_head)-len(big_tail)
                    while remaining:
                        n=min(262144,remaining)
                        self.wfile.write(bytes(n))
                        remaining-=n
                    self.wfile.write(big_tail)
                    return
                return self.send(200,jpeg[::-1] if mode=="bad-original" else jpeg)
            if path=="/companion":
                assert self.path=="/companion?sig="+flow
                return self.send(200,video[::-1] if mode in ("dual-corrupt","safe-corrupt") else video)
            if path=="/face":
                assert self.path=="/face?sig="+flow
                if mode=="face-expired":
                    return self.send(403,b"")
                return self.send(403 if mode=="face-denied-body" else 200,payload)
            if path=="/video":
                assert self.path=="/video?sig="+flow
                if mode=="cut":
                    assert not self.headers.get("Range")
                    events.append([case,"GET",cdn,path,200])
                    self.send_response(200)
                    self.send_header("Content-Length",str(len(video)))
                    self.end_headers()
                    self.wfile.write(video[:65536])
                    self.close_connection=True
                    return
                assert self.headers["Range"]=="bytes=65536-"
                ranges.append([case,65536])
                if mode=="restart-video":
                    return self.send(200,video)
                offset=65535 if mode=="bad-range" else 65536
                return self.send(206,video[65536:],**{"Content-Range":f"bytes {offset}-{len(video)-1}/{len(video)}"})
            assert self.path == "/media?sig="+flow
            if android and "Range" in self.headers:
                start=65536*len(ranges)
                stop=min(start+65536,len(payload))
                assert start<stop and self.headers["Range"]==f"bytes={start}-{stop-1}"
                ranges.append([start,stop])
                return self.send(206,payload[start:stop],**{"Content-Range":f"bytes {start}-{stop-1}/{len(payload)}"})
            return self.send(200, payload)
        good = cookie and self.headers.get("Cookie") == "X-APPLE-WEBAUTH-TOKEN="+cookie
        if host==photos:
            assert good and self.path.endswith("?dsid="+owner) and data["zoneName"]=="PrimarySync"
            if mode.startswith("dual-"):
                if path.endswith("/createUploadUrl"):
                    assert data["assets"]=={slot_ids[len(slots)]:len(jpeg if not slots else video)}
                    slot=slot_ids[len(slots)]
                    return self.send(200,{"uploadUrls":{slot:"https://"+cdn+"/upload?sig="+slot}})
                assert path.endswith("/putAsset") and data["importGroup"]==new and not committed
                assert [f["fileName"] for f in data["files"]]==["new.jpg","new.mov"]
                for f,slot in zip(data["files"],slot_ids,strict=True):
                    assert f["singleFileUploadRequest"]["receipt"]==slot and slots[slot]==f["singleFileUploadRequest"]["fileChecksum"]
                committed.update({master:entry(master,"CPLMaster",resOriginalRes={"size":len(jpeg),"downloadURL":"https://"+cdn+"/readback?sig="+flow},
                                resOriginalVidComplRes={"size":len(video),"downloadURL":"https://"+cdn+"/companion?sig="+flow}),
                                asset:entry(asset,"CPLAsset",masterRef={"recordName":master})})
                live_events.append([case,"register",sha((master+asset).encode())])
                if mode=="dual-lost":
                    events.append([case,"POST",host,path,None])
                    self.close_connection=True
                    return
                return self.send(200,[dict(cplMaster=master,cplAsset=asset,response={"status":200})])
            if mode.startswith("audit-"):
                if path.endswith("/createUploadUrl"):
                    group,=data["assets"]
                    assert data["assets"][group]==len(jpeg) and group not in audit_jobs
                    return self.send(200,{"uploadUrls":{group:"https://"+cdn+"/upload?sig="+flow}})
                group=data["importGroup"]
                assert path.endswith("/putAsset") and group not in audit_jobs
                assert data["files"][0]["fileName"]=="new.jpg" and data["files"][0]["singleFileUploadRequest"]["receipt"]==flow
                assert received==[sha(jpeg)]*(len(audit_jobs)+1)
                audit_jobs.add(group)
                status=409 if committed else 200
                assert (group==new)==(status==200)
                if not committed:
                    committed.update({master:entry(master,"CPLMaster",resOriginalRes=dict(size=len(jpeg),downloadURL=f"https://{cdn}/readback?sig={flow}")),
                                      asset:entry(asset,"CPLAsset",masterRef=dict(recordName=master),isDeleted=0,assetDate=capture_ms,locationData=label)})
                audit_events.append([case,sha(group.encode()),sha((master+asset).encode()),received[-1],status])
                if mode=="audit-lost":
                    events.append([case,"POST",host,path,None])
                    self.close_connection=True
                    return
                return self.send(status,[dict(cplMaster=master,cplAsset=asset,response=dict(status=status))])
            if path.endswith("/createUploadUrl"):
                assert data["assets"]=={new:big_size if mode=="big" else len(jpeg)}
                if mode=="private-slot":
                    return self.send(200,{"uploadUrls":{new:"https://192.168.1.1/upload?sig="+flow}})
                if mode=="quota-full":
                    return self.send(403)
                return self.send(200,{"uploadUrls":{new:"https://"+cdn+"/upload?sig="+flow}})
            assert path.endswith("/putAsset") and data["importGroup"]==new and not committed
            registrations.append([case,sha(new.encode()),sha((master+asset).encode()),big_hash if mode=="big" else received[-1]])
            file, = data["files"]
            assert file["fileName"]==source_name and file["singleFileUploadRequest"]["receipt"]==flow
            committed.update({master:entry(master,"CPLMaster",resOriginalRes={"size":big_size if mode=="big" else len(jpeg),"downloadURL":"https://"+cdn+"/readback?sig="+flow}),
                              asset:entry(asset,"CPLAsset",masterRef={"recordName":master})})
            if mode in ("lost-commit","probe-batch"):
                self.close_connection=True
                events.append([case,"POST",host,path,None])
                return
            status=409 if mode=="duplicate" else 200
            return self.send(status,[dict(cplMaster=master,cplAsset=asset,response={"status":status})])
        if host == cloud:
            assert good and self.path.endswith("?dsid="+owner)
            if mode.startswith("initial-trash-"):
                return initial_peer(self,path,data)
            if mode.startswith("policy-pair"):
                return self.server.pair.cloud(self,path,data,entry,mode,cdn,flow)
            if path.endswith("/zones/list"):
                assert data=={} and self.command=="POST"
                if "/shared/" in path:
                    shared_zone=dict(zoneName=zone if mode=="clash" else "SharedSync")
                    if mode!="no-owner":
                        shared_zone["ownerRecordName"]=other
                    return self.send(200,dict(zones=[dict(zoneID=shared_zone)]))
                return self.send(200,dict(zones=[dict(zoneID=scope),dict(zoneID=dict(zoneName=rnd()),deleted=True)]))
            if "/shared/" in path:
                assert data["zoneID"]==dict(zoneName=shared[0],ownerRecordName=shared[1],zoneType="REGULAR_CUSTOM_ZONE")
                assert data["records"]==[dict(recordName="cloudkit.zoneshare")]
                participants=[dict(userIdentity=dict(userRecordName=k)) for k in (rnd(),rnd())]
                return self.send(200,dict(records=[dict(zoneID=data["zoneID"],recordName="cloudkit.zoneshare",
                                                        participants=participants if mode!="no-identity" else [])]))
            if path.endswith("/query") and data["query"]["recordType"]=="CheckIndexingState":
                assert data=={"zoneID":scope,"query":{"recordType":"CheckIndexingState"}}
                index_checks.append([case,mode!="index-busy"])
                return self.send(200,dict(records=[entry(rnd(),"CheckIndexingState",state="RUNNING" if mode=="index-busy" else "FINISHED")]))
            if mode.startswith(("audit-","late-")) and path.endswith("/lookup"):
                names=[r["recordName"] for r in data["records"]]
                assert names in ([asset],[master,asset]) and data["zoneID"]==scope
                return self.send(200,dict(records=[committed[n] for n in names]))
            if mode.startswith("probe-") and path.endswith("/lookup"):
                assert data["zoneID"]==scope
                names=[r["recordName"] for r in data["records"]]
                for kind,(_,mid,data_bytes) in samples.items():
                    if names==[mid]:
                        key_name="resOriginalVidComplRes" if kind=="live" else "resOriginalRes"
                        f={key_name:dict(size=len(data_bytes),downloadURL=f"https://{cdn}/{kind}?sig={flow}")}
                        return self.send(200,dict(records=[entry(mid,"CPLMaster",**f)]))
                if mode=="probe-batch" and names==list(earlier):
                    return self.send(200,dict(records=list(earlier.values())))
                if names==[record]:
                    return self.send(200,dict(records=[entry(record,"CPLAsset",masterRef=dict(recordName=master),isDeleted=0,isHidden=0,isExpunged=0)]))
                if names==[master]:
                    hostpart="192.168.10.8" if mode=="probe-private" else cdn
                    return self.send(200,dict(records=[entry(master,"CPLMaster",resJPEGThumbRes=dict(size=len(thumb_bytes),
                        downloadURL="https://"+hostpart+"/thumb?sig="+flow))]))
                assert names==[master,asset] and len(committed)==2
                return self.send(200,dict(records=list(committed.values())))
            if mode.startswith("safe-"):
                rev=tag+"x" if kept["trash"] else tag
                photo=entry(subject,"CPLAsset",masterRef=dict(recordName=record),isHidden=0,isDeleted=int(kept["trash"]),isExpunged=0,assetDate=1700000000000 if policies else 123456789)
                photo["recordChangeTag"]=rev
                if path.endswith("/zone"):
                    z,=data["zones"]
                    assert z["zoneID"]==scope and z["desiredRecordTypes"]==["CPLAsset"] and not z["reverse"]
                    if "syncToken" not in z:
                        return self.send(200,{"zones":[dict(zoneID=scope,records=[photo],moreComing=True,syncToken=mark)]})
                    assert z["syncToken"]==mark
                    if mode=="safe-other-owner":
                        return self.send(200,{"zones":[dict(zoneID=scope,records=[dict(photo,recordName=rnd())],moreComing=False,syncToken=terminal_token)]})
                    if mode=="safe-shift" and any(e[0]==case and e[3]=="/companion" for e in events):
                        return self.send(503)
                    if mode=="safe-cut":
                        return self.send(503)
                    return self.send(200,{"zones":[dict(zoneID=scope,records=[photo] if mode=="safe-duplicate" else [],moreComing=False,syncToken=terminal_token)]})
                assert data["zoneID"]==scope
                if path.endswith("/modify"):
                    op,=data["operations"]
                    assert data["atomic"] and op["operationType"]=="update" and not kept["trash"]
                    assert op["record"]==dict(recordName=subject,recordType="CPLAsset",recordChangeTag=tag,fields={"isDeleted":{"value":1}})
                    kept.update(trash=True,writes=kept["writes"]+1)
                    self.ticket[2]+=1
                    photo["recordChangeTag"]=tag+"x"
                    return self.send(200,dict(records=[dict(recordName=subject,recordType="CPLAsset",recordChangeTag=tag+"x",fields={})]))
                assert path.endswith("/lookup") and [x["recordName"] for x in data["records"]]==[record,subject]
                original=entry(record,"CPLMaster",isExpunged=0,isDeleted=0,
                    filenameEnc=encode("asset.JPG"),resOriginalRes={"size":len(payload),"downloadURL":"https://"+cdn+"/media?sig="+flow},
                    resOriginalVidComplRes={"size":len(video),"downloadURL":"https://"+cdn+"/companion?sig="+flow})
                if mode=="safe-stale" and events[-1][3]=="/companion":
                    original["recordChangeTag"]=rnd()
                return self.send(200,dict(records=[original,photo]))
            if mode.startswith("since-") and path.endswith("/changes/zone"):
                req,=data["zones"]
                assert req["desiredRecordTypes"]==["CPLAlbum"] and req["zoneID"]==scope and not req["reverse"]
                assert req["syncToken"] in (album_cursor,next_page)
                first_page=req["syncToken"]==album_cursor
                rows=[links[created]] if first_page else []
                if not first_page and mode=="since-many":
                    rows=[dict(links[created],recordName=rnd())]
                if not first_page and mode=="since-gone":
                    rows=[dict(recordName=created,deleted=True)]
                return self.send(200,dict(zones=[dict(zoneID=scope,records=rows,moreComing=first_page,
                                                syncToken=next_page if first_page else changed_cursor)]))
            if mode in ("album-write","album-partial") or mode.startswith("since-"):
                assert data["zoneID"]==scope
                if path.endswith("/lookup"):
                    if mode=="album-partial" and any(r["recordName"]==third for r in data["records"]):
                        return self.send(503)
                    lookup={second:entry(second,"CPLAsset"),third:entry(third,"CPLAsset"),folder:entry(folder,"CPLAlbum",albumType=3),record:entry(record,"CPLAsset"),**links}
                    return self.send(200,dict(records=[lookup.get(r["recordName"],dict(recordName=r["recordName"],serverErrorCode="NOT_FOUND")) for r in data["records"]]))
                if path.endswith("/query"):
                    assert data["query"]["recordType"]=="CPLContainerRelationLiveByPosition"
                    assert next(x for x in data["query"]["filterBy"] if x["fieldName"]=="parentId")["fieldValue"]["value"]==created
                    members=[x for x in links.values() if x["recordType"]=="CPLContainerRelation"]
                    return self.send(200,dict(records=members or [entry(rnd(),"CPLContainerRelation",containerId=created,position=100)]))
                assert path.endswith("/modify") and data["atomic"]
                op,=data["operations"]
                assert op["operationType"]=="create"
                item=op["record"]
                fields={key:f["value"] for key,f in item["fields"].items()}
                if item["recordType"]=="CPLAlbum":
                    assert fields["albumNameEnc"]==encode(label)
                    if fields["albumType"]==3:
                        assert "parentId" not in fields
                        name=subfolder
                    else:
                        assert fields["albumType"]==0 and fields["parentId"]==folder
                        name=created
                    assert "recordName" not in item
                else:
                    n=len([x for x in links.values() if x["recordType"]=="CPLContainerRelation"])
                    target=[record,second,third][n]
                    name=target+"-IN-"+created
                    assert item["recordType"]=="CPLContainerRelation" and item["recordName"]==name
                    assert fields==dict(itemId=target,containerId=created,position=100+(n+1)*1024)
                assert name not in links
                links[name]=entry(name,item["recordType"],**fields)
                edits.append([case,item["recordType"]])
                self.ticket[2]+=1
                return self.send(200,dict(records=[links[name]]))
            if path.endswith("/records/query"):
                assert data["zoneID"]==scope and data["resultsLimit"]==200
                filters={f["fieldName"]:f["fieldValue"]["value"] for f in data["query"]["filterBy"]}
                assert filters["direction"]=="ASCENDING" and filters["startRank"] in ((0,2,5) if mode in ("probe-live","probe-live-repeat","probe-offset") else (0,2))
                if mode.startswith("smart-"):
                    kind=mode[6:]
                    assert data["query"]["recordType"]==smart_types.get(kind,"CPLAssetAndMasterInSmartAlbumByAssetDate")
                    assert filters.get("smartAlbum")== (None if kind in smart_types else kind)
                if mode.startswith("probe-"):
                    assert {"assetDate","filenameEnc","resOriginalRes"}<=set(data["desiredKeys"])
                    if mode=="probe-malformed":
                        return self.send(200,dict(records=label))
                    if mode=="probe-unavailable":
                        return self.send(503)
                    rows=[entry(record,"CPLAsset",assetDate="secret-"+label if mode=="probe-type" else 12345678,masterRef=dict(recordName=master)),
                          entry(master,"CPLMaster",resOriginalRes={"size":0 if mode=="probe-size" else len(jpeg)},
                                filenameEnc="%%" if mode=="probe-name" else base64.b64encode(label.encode()).decode()),
                          entry(subject,"CPLAsset",assetDate=int(mode!="probe-date"),masterRef=dict(recordName=rnd() if mode=="probe-ref" else master))]
                    if mode in ("probe-live","probe-live-repeat","probe-offset"):
                        assert {"resOriginalVidComplRes","resOriginalFingerprint"}<=set(data["desiredKeys"])
                        if data["query"]["recordType"] in (smart_types["HIDDEN"],smart_types["DELETED"]):
                            return self.send(200,dict(records=[],syncToken=tokens[7]))
                        if filters["startRank"]==0:
                            return self.send(200,dict(records=rows,syncToken=tokens[8]))
                        rows=[]
                        for kind,(aid,mid,data_bytes) in samples.items():
                            ext={"heic":"HEIC","live":"jpg","video":"mp4"}[kind]
                            fields=dict(resOriginalFingerprint=flow,resOriginalRes=dict(size=len(data_bytes)),filenameEnc=base64.b64encode((rnd()+"."+ext).encode()).decode())
                            if kind=="live":
                                fields["resOriginalVidComplRes"]=dict(size=len(data_bytes))
                            rows.extend([entry(aid,"CPLAsset",assetDate=123,masterRef=dict(recordName=mid)),entry(mid,"CPLMaster",**fields)])
                    return self.send(200,dict(records=rows if filters["startRank"]==(2 if mode in ("probe-live","probe-live-repeat","probe-offset") else 0) else [],syncToken="" if mode=="probe-token" else rnd()))
                rows=[entry(record,"CPLAsset",masterRef=dict(recordName=master)),entry(master,"CPLMaster"),
                      entry(subject,"CPLAsset",masterRef=dict(recordName=master))]
                return self.send(200,dict(records=rows if not filters["startRank"] or mode=="rank-loop" else []))
            if path.endswith("/changes/zone"):
                req,=data["zones"]
                assert req["zoneID"]==scope and req["reverse"] is False
                cursor=req.get("syncToken")
                if "CPLPerson" in req["desiredRecordTypes"]:
                    assert "position" in req["desiredKeys"]
                    assert "CPLMemory" in req["desiredRecordTypes"]
                    if mode=="album-expired" and cursor==changed_cursor:
                        return self.send(200,dict(zones=[dict(zoneID=scope,serverErrorCode="CHANGE_TOKEN_EXPIRED")]))
                    if mode=="catalog-changes":
                        assert cursor==album_cursor
                        return self.send(200,{"zones":[dict(zoneID=scope,records=[dict(recordName=face,deleted=True)],
                            syncToken=changed_cursor,moreComing=False)]})
                    if mode=="orphan":
                        rows=[entry(album,"CPLAlbum",albumType=0,parentId=rnd())]
                    elif mode=="cycle":
                        rows=[entry(merged,"CPLPerson",mergeTargetRef=dict(recordName=merged)),
                              entry(face,"CPLFaceCrop",personRef=dict(recordName=merged))]
                    elif cursor==next_page:
                        rows=[entry(folder,"CPLAlbum",albumType=3,position=10),
                              entry(memory,"CPLMemory",title=encode("Lake"),createDate=1234,isFavorite=1,
                                assetList=encode(memory_asset+" "+memory_asset),graphData=encode(memory_person)),
                              entry(merged,"CPLPerson",mergeTargetRef=dict(recordName=person)),
                              entry(extra,"CPLFaceCrop",personRef=dict(recordName=merged)),
                              dict(recordName=retired,deleted=True),
                              entry(rnd(),"CPLContainerRelation",containerId=album,itemId=subject,position=-2),
                              entry(rnd(),"CPLContainerRelation",containerId=album,itemId=record,position=10)]
                    else:
                        assert cursor is None
                        rows=[entry(retired,"CPLFaceCrop",personRef=dict(recordName=person)),
                          entry(album,"CPLAlbum",albumType=0,parentId=folder,albumNameEnc=encode("Blue")),
                          entry(rnd(),"CPLContainerRelation",containerId=album,itemId=record),
                          entry(person,"CPLPerson",isDeleted=0,personFullNameEnc=encode(person_label),manualSortOrder=9),
                          entry(pet,"CPLPerson",displayName=encode("Paws"),manualSortOrder=17),
                          entry(pet_face,"CPLFaceCrop",personRef=dict(recordName=pet)),
                          entry(unassigned,"CPLFaceCrop"),
                          entry(face,"CPLFaceCrop",personRef={"recordName":person})]
                        return self.send(200,{"zones":[dict(zoneID=scope,records=rows,syncToken=next_page,moreComing=True)]})
                    return self.send(200,{"zones":[dict(zoneID=scope,records=rows,syncToken=album_cursor,moreComing=False)]})
                assert req["desiredRecordTypes"]==["CPLAsset"]
                if mode.startswith("late-"):
                    assert cursor in (None,"before")
                    if cursor:
                        committed[asset]["fields"]["locationData"]=dict(value=label)
                    return self.send(200,dict(zones=[dict(zoneID=scope,records=[committed[asset]],moreComing=False,syncToken="after" if cursor else "before")]))
                if mode.startswith("audit-"):
                    if not committed:
                        assert cursor is None
                        changes,after=[],before_upload
                    elif mode in ("audit-wait","audit-clean","audit-false"):
                        assert cursor==after_upload
                        changes=[] if mode=="audit-wait" else [dict(recordName=asset,deleted=True)]
                        after=rnd()
                    else:
                        assert cursor==before_upload
                        changes=[entry(asset,"CPLAsset",isExpunged=0)]
                        if mode=="audit-many":
                            changes.append(dict(recordName=rnd(),deleted=True))
                        after=after_upload
                    return self.send(200,dict(zones=[dict(zoneID=scope,syncToken=after,moreComing=False,records=changes)]))
                if mode in ("probe-live","probe-live-repeat"):
                    assert cursor==(tokens[0] if mode=="probe-live-repeat" else tokens[8])
                    delta=[] if cursor==tokens[0] else [{"recordName":removed,"deleted":True}]
                    return self.send(200,dict(zones=[dict(zoneID=scope,syncToken=tokens[0],moreComing=False,records=delta)]))
                observed.append([case,sha(cursor.encode()) if cursor else None])
                if mode=="reset" and cursor:
                    assert cursor==tokens[2]
                    return self.send(200,{"zones":[dict(zoneID=scope,serverErrorCode="CHANGE_TOKEN_EXPIRED")]})
                if mode=="cut-page" and cursor==tokens[1]:
                    return self.send(503)
                if cursor is None:
                    next_id=3 if mode=="reset" else 0
                    rows=[entry(record,"CPLAsset",isExpunged=0)]
                elif cursor==tokens[0]:
                    next_id=1
                    rows=[dict(recordName=removed,deleted=True)]
                elif cursor==tokens[1]:
                    next_id=2
                    rows=[entry(record,"CPLAsset",isExpunged=0)]
                elif (cursor==tokens[3] or android and cursor==tokens[2]) and favorite:
                    next_id=4
                    rows=[entry(record,"CPLAsset",isExpunged=0)]
                elif mode=="flag" and cursor==tokens[4+revision()]:
                    assert req["desiredKeys"]==["isExpunged"]
                    next_id=5+revision()
                    rows=[entry(subject,"CPLAsset",isExpunged=0)]
                elif cursor==tokens[4] and restored:
                    next_id=5
                    rows=[entry(trash,"CPLAsset",isExpunged=0)]
                else:
                    next_id=tokens.index(cursor)
                    rows=[]
                return self.send(200,{"zones":[dict(zoneID=scope,records=rows,syncToken=tokens[next_id],moreComing=next_id==1)]})
            assert data["zoneID"] == scope
            if mode=="ref-alias":
                assert path.endswith("/lookup") and data["records"]==[dict(recordName=ref_alias)]
                row=entry(ref_alias,"CPLAsset",isHidden=0,isExpunged=0,isDeleted=0,masterRef=dict(recordName=ref_subjects["changed"][2]))
                return self.send(200,dict(records=[row]))
            if mode.startswith("ref-after-"):
                kind=mode.removeprefix("ref-after-")
                item,original,replacement=ref_subjects[kind]
                if path.endswith("/modify"):
                    assert kind not in ref_applied
                    assert data["atomic"] is True
                    op,=data["operations"]
                    assert op==dict(operationType="update",record=dict(recordName=item,recordType="CPLAsset",
                                    recordChangeTag=tag,fields={"isDeleted":{"value":1}}))
                    ref_applied.add(kind)
                    writes.append([case,"CPLAsset","isDeleted",1])
                    self.ticket[2]+=1
                else:
                    assert path.endswith("/lookup") and data["records"]==[dict(recordName=item)]
                applied=kind in ref_applied
                row=entry(item,"CPLAsset",isHidden=0,isExpunged=0,isDeleted=int(applied),masterRef=dict(recordName=original))
                if applied:
                    row["recordChangeTag"]=tag+"x"
                    if path.endswith("/lookup"):
                        if kind=="missing":
                            del row["fields"]["masterRef"]
                        else:
                            row["fields"]["masterRef"]["value"]["recordName"]=replacement
                return self.send(200,dict(records=[row]))
            if mode.startswith("face-"):
                assert data["records"]==[dict(recordName=face)]
                hostpart="127.0.0.1" if mode=="face-private" else cdn
                row=entry(face,"CPLFaceCrop",personRef=dict(recordName=person),
                          resFaceCropRes=dict(downloadURL="https://"+hostpart+"/face?sig="+flow))
                return self.send(200,dict(records=[row]))
            if mode.startswith("copy-"):
                assert path.endswith("/lookup") and [r["recordName"] for r in data["records"]]==[subject,record]
                photo=entry(subject,"CPLAsset",masterRef=dict(recordName=record),isHidden=0,isDeleted=0,isExpunged=0,assetDate=123456789)
                original=entry(record,"CPLMaster",isExpunged=0,isDeleted=0,resOriginalRes=dict(size=len(payload)),
                               resOriginalVidComplRes=dict(size=len(video)))
                if mode=="copy-stale" and events[-1][3].endswith("/lookup"):
                    photo["recordChangeTag"]=rnd()
                if mode=="copy-date":
                    del photo["fields"]["assetDate"]
                if mode=="copy-trash":
                    photo["fields"]["isDeleted"]["value"]=1
                return self.send(200,dict(records=[original,photo]))
            if mode=="album":
                if path.endswith("/modify"):
                    item,=data["operations"]
                    assert item["record"]["recordName"]==album and item["record"]["recordChangeTag"]==tag
                    assert base64.b64decode(item["record"]["fields"]["albumNameEnc"]["value"]).decode()==label
                    album_state.update(name=label,tag=rnd())
                    writes.append([case,"CPLAlbum","albumNameEnc"])
                    self.ticket[2]+=1
                else:
                    assert data["records"]==[{"recordName":album}]
                row=entry(album,"CPLAlbum",albumType=0,albumNameEnc=base64.b64encode(album_state["name"].encode()).decode())
                row["recordChangeTag"]=album_state["tag"]
                return self.send(200,dict(records=[row]))
            if mode.startswith("dual-"):
                assert path.endswith("/lookup") and [r["recordName"] for r in data["records"]]==[master,asset]
                assert len(committed)==2
                live_events.append([case,"lookup",sha((master+asset).encode())])
                return self.send(200,{"records":list(committed.values())})
            if mode=="await-index":
                assert [r["recordName"] for r in data["records"]]==[master,asset] and len(committed)==2
                return self.send(200,dict(records=[]))
            if android and committed and path.endswith("/lookup") and len(data["records"])==2:
                assert [r["recordName"] for r in data["records"]]==[master,asset]
                return self.send(200,{"records":list(committed.values())})
            if mode in ("big","upload","interrupted-upload","duplicate","broken-link","bad-original","reconcile","moved","pair"):
                assert path.endswith("/lookup") and [r["recordName"] for r in data["records"]]==[master,asset]
                if mode=="moved" and events[-1][3]=="/readback":
                    changed=dict(committed[master],recordChangeTag=rnd())
                    return self.send(200,{"records":[changed,committed[asset]]})
                if mode=="pair":
                    paired=json.loads(json.dumps(committed[master]))
                    paired["fields"]["resOriginalVidComplRes"]=dict(value=dict(size=len(video),downloadURL="https://"+cdn+"/companion?sig="+flow))
                    return self.send(200,{"records":[paired,committed[asset]]})
                if mode=="broken-link":
                    return self.send(200,{"records":[committed[master],entry(asset,"CPLAsset",masterRef={"recordName":rnd()})]})
                return self.send(200,{"records":list(committed.values())})
            if path.endswith("/modify"):
                op,=data["operations"]
                change=op["record"]
                name=change["recordName"]
                assert op["operationType"]=="update" and change["recordChangeTag"]==(versions[revision()] if name==subject else tag)
                assert data["zoneID"]==scope and data["atomic"] is True
                if name==gap:
                    assert mode=="gap" and change["fields"]=={"isDeleted":{"value":0}}
                    writes.append([case,"CPLAsset","isDeleted",0])
                    self.ticket[2]+=1
                    return self.send(200,dict(records=[dict(recordName=gap,recordType="CPLAsset",recordChangeTag=tag+"x",fields={})]))
                if name==subject:
                    k,n=[("isHidden",1),("isHidden",0),("isDeleted",1)][revision()]
                    assert mode=="flag" and change["fields"]=={k:{"value":n}}
                    flags[k]=n
                    flag_cases.add(case)
                    writes.append([case,"CPLAsset",k,n])
                    self.ticket[2]+=1
                elif name==trash:
                    if mode=="restore-conflict":
                        return self.send(409)
                    if mode in ("wrong-zone","ambiguous"):
                        reply=dict(recordName=name,recordType="CPLAsset",recordChangeTag=tag+"x",fields={})
                        if mode=="wrong-zone":
                            reply["zoneID"]=dict(scope,zoneName=rnd())
                        return self.send(200,dict(records=[reply]))
                    assert change["fields"]=={"isDeleted":{"value":0}} and not restored
                    writes.append([case,"CPLAsset","isDeleted",0])
                    self.ticket[2]+=1
                    restored=True
                else:
                    assert name==record and change["fields"]=={"isFavorite":{"value":1}} and not favorite
                    if mode=="conflict" or android and not any(e[3].endswith("/modify") for e in events):
                        return self.send(409)
                    writes.append([case,"CPLAsset","isFavorite",1])
                    self.ticket[2]+=1
                    favorite=True
            else:
                assert path.endswith("/lookup")
                item,=data["records"]
                name=item["recordName"]
            if name==gap:
                row=entry(gap,"CPLAsset",isDeleted=1,isHidden=0,isExpunged=0)
                if mode=="gap" and writes[-1][0]==case:
                    del row["fields"]["isDeleted"]
                    row["recordChangeTag"]=tag+"x"
            elif name==subject:
                row=entry(subject,"CPLAsset",masterRef=dict(recordName=record),isExpunged=0,**flags)
                row["recordChangeTag"]=versions[revision()]
                if mode=="ref-missing":
                    del row["fields"]["masterRef"]
                elif mode=="ref-changed":
                    row["fields"]["masterRef"]["value"]["recordName"]=master
            elif android and name==master:
                row=entry(master,"CPLMaster",resOriginalRes=dict(size=len(payload),downloadURL="https://"+cdn+"/media?sig="+flow))
            elif mode in ("media","cut","bad-range","resume","restart-video"):
                row=entry(record,"CPLMaster",resOriginalRes=dict(size=len(payload),downloadURL="https://"+cdn+"/media?sig="+flow),
                          resOriginalVidComplRes=dict(size=len(video),downloadURL="https://"+cdn+"/video?sig="+flow))
            else:
                assert name in (trash,record)
                row=entry(name,"CPLAsset",isDeleted=int(name==trash and not restored),
                          isFavorite=int(name==record and favorite),isExpunged=0,isHidden=0)
                if (name==trash and restored) or (name==record and favorite):
                    row["recordChangeTag"]=tag+"x"
            if path.endswith("/modify") and name==trash:
                del row["zoneID"],row["fields"]["isDeleted"]
            return self.send(200,{"records":[row]})
        assert (host == setup or host=="p00-setup.icloud.com" and path.endswith("/storageUsageInfo")) and path.startswith("/setup/ws/1/")
        headers = {}
        if path.endswith("/accountLogin"):
            assert data["dsWebAuthToken"] == token and data["extended_login"] is True
            if mode in ("probe-renew","probe-denied"):
                assert not self.headers.get("Cookie") and data["trustToken"]==trust
                if mode=="probe-denied":
                    return self.send(401)
            if trusted:
                assert data["trustToken"] == ("" if mode in ("trusted","lost-store","vector") else trust)
                if mode == "timeout":
                    return self.send(503)
                token, cookie = rnd(), rnd()
                if mode == "lost-store":
                    # Remove only this child's alias after the real lookup and peer rotation.
                    alias.unlink()
                headers = {"Set-Cookie":"X-APPLE-WEBAUTH-TOKEN="+cookie+"; Domain=.icloud.com"+(".cn" if china else "")+"; Path=/; Secure; HttpOnly",
                           "X-Apple-Session-Token":token}
        else:
            if path.endswith("/validate") and cookie is None:
                assert self.headers["Cookie"]=="X-APPLE-WEBAUTH-TOKEN="+revoked[0]
                return self.send(401)
            if mode=="two-profiles" and path.endswith("/validate"):
                expected=((cookie,owner),(second_cookie,other))[sum(e[0]==case for e in events)]
                assert self.headers["Cookie"]=="X-APPLE-WEBAUTH-TOKEN="+expected[0]
                return self.send(200,dict(dsInfo={"dsid":expected[1],"hsaVersion":2},hsaTrustedBrowser=True,hsaChallengeRequired=False,isADPEnabled=False,
                    webservices={"ckdatabasews":{"url":"https://"+cloud},"photosupload":{"url":"https://"+photos}}))
            if mode in ("probe-renew","probe-denied","probe-rate") and path.endswith("/validate"):
                assert good
                return self.send({"probe-renew":421,"probe-denied":401,"probe-rate":429}[mode])
            if mode=="probe-offline" and path.endswith("/validate"):
                assert good
                return self.send(503)
            if mode=="matrix-mail" and path.endswith("/validate"):
                assert good
                return self.send(200,dict(dsInfo={"dsid":owner,"hsaVersion":2,"hasICloudQualifyingDevice":True},
                        hsaChallengeRequired=True,hsaTrustedBrowser=False,webservices={}))
            if mode in ("matrix-consent","matrix-denied") and not path.endswith("/validate"):
                assert good
                params=urllib.parse.parse_qs(self.path.partition("?")[2])
                assert params["dsid"]==[owner] and params["clientId"][0].startswith("auth-")
                if path.endswith("/requestWebAccessState"):
                    self.server.workflow=data["workflowUuid"]
                    assert uuid.UUID(self.server.workflow).version==4
                    return self.send(200,dict(isWebAccessAllowed=mode=="matrix-consent",isDeviceConsentedForPCS=True))
                if path.endswith("/generateSessionIdToken"):
                    assert self.command=="GET"
                    return self.send(200,{})
                assert path.endswith("/requestPCS") and data==dict(workflowUuid=self.server.workflow,appName="photos",
                                                               derivedFromUserAction=True,isFinalAttempt=False)
                return self.send(200,dict(status="success"))
            if mode=="profile-expired" and path.endswith("/validate"):
                assert good
                return self.send(401)
            if mode == "invalidated":
                assert not good and self.headers.get("Cookie") == "X-APPLE-WEBAUTH-TOKEN="+previous
                return self.send(401)
            assert good
            if path.endswith("/logout"):
                assert self.path.endswith("?dsid="+owner) and self.headers["Content-Type"]=="text/plain;charset=UTF-8"
                assert data == {"trustBrowser":False,"allBrowsers":False}
                if mode == "timeout":
                    return self.send(503)
                if mode=="explicit-no":
                    return self.send(200,dict(success=False))
                if mode=="empty-204":
                    return self.send(204,b"")
                if mode=="lying":
                    return self.send(200,dict(success=True))
                if mode=="no-op":
                    return self.send(200)
                revoked[:]=[cookie]
                cookie = token = None
                return self.send(200,dict(success=True))
            if path.endswith("/storageUsageInfo"):
                assert not body and self.path.endswith("?dsid="+owner)
                if mode=="quota-drift" and host!=setup:
                    return self.send(200,dict(storageUsageInfo=dict(totalStorageInBytes=10001,usedStorageInBytes=used)))
                if mode=="no-room":
                    return self.send(200,dict(storageUsageInfo=dict(totalStorageInBytes=used,usedStorageInBytes=used)))
                if mode=="dual-quota":
                    return self.send(200,dict(storageUsageInfo=dict(totalStorageInBytes=len(jpeg)+len(video)-1,usedStorageInBytes=0)))
                if mode.startswith("audit-") or mode in ("probe-batch","probe-write","probe-bad","await-index","index-busy") or mode.startswith("dual-") or mode in ("upload","interrupted-upload","duplicate","quota-full","lost-commit","big","abort","private-slot"):
                    return self.send(200,dict(storageUsageInfo=dict(totalStorageInBytes=1<<34,usedStorageInBytes=used)))
                if mode in ("categories","repeated-category"):
                    media=[dict(mediaKey="PHOTO",displayLabel=label,usageInBytes=used),
                           dict(mediaKey="VIDEO" if mode=="categories" else "PHOTO",usageInBytes=0)]
                    return self.send(200,dict(storageUsageInfo=dict(totalStorageInBytes=10000,usedStorageInBytes=used),
                        quotaStatus={"almost-full":True,"overQuota":False},storageUsageByMedia=media,familyStorageUsageInfo=dict(familyMembers=[dict(fullName=user,usageInBytes=used)])))
                if mode=="invalid-quota":
                    return self.send(200,{"storageUsageInfo":{"usedStorageInBytes":used},"familyStorageUsageInfo":{"familyMembers":[{"fullName":user,"usageInBytes":used}]}})
                return self.send(200, {"storageUsageInfo":{"totalStorageInBytes":10000,"usedStorageInBytes":used},"familyStorageUsageInfo":{"familyMembers":[{"fullName":user,"usageInBytes":used}]}})
            assert path.endswith("/validate")
        if android and path.endswith("/validate") and sum(e[3].endswith("/validate") for e in events)==3:
            return self.send(403)
        switch=android and path.endswith("/validate") and sum(e[3].endswith("/validate") for e in events)==2
        return self.send(200, dict(dsInfo={"dsid":other if mode == "switch" or switch else owner,"hsaVersion":2},
            hsaChallengeRequired=not trusted,hsaTrustedBrowser=trusted,isADPEnabled=mode=="adp",
            webservices={"photosupload":{"url":"https://"+photos},"ckdatabasews":{"url":"https://"+cloud+(".cn" if china else "")}}), **headers)

    def do_GET(self):
        # Record ingress before reading or validating the request body.
        # Each ticket stays bound to its original case even after disconnect.
        self.ticket=None
        if self.path.partition("?")[0].endswith("/modify"):
            self.ticket=[case,1,0,0]
            modify_log.append(self.ticket)
        try:
            self.serve()
        except Exception:
            errors.append(case)
            self.send(500)

    do_POST = do_PUT = do_GET


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    bus = "unix:path=unused" if android else os.environ["DBUS_SESSION_BUS_ADDRESS"]
    assert bus.startswith("unix:path=")
    alias = root/"test-bus"
    ca, key = root/"local.pem", root/"key"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
                    "-addext","basicConstraints=critical,CA:FALSE","-addext","subjectAltName=IP:127.0.0.1,IP:127.0.0.2","-keyout",key,"-out",ca], check=True, capture_output=True)
    race = len(sys.argv) == 4 and sys.argv[2] == "--retention-race"
    server_type = ThreadingHTTPServer if race else HTTPServer
    server = server_type(("127.0.0.1",0),Peer)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(ca,key)
    server.socket = tls.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    profile, favorite = rnd(), False
    revoked=[]
    outcomes=[]
    interrupted=[]
    source_name="new.jpg"
    new, received, committed = str(uuid.uuid4()), [], {}
    if sys.argv[2:]==["--automation"]:
        from automation_auth import installed,sample
        archive=sha(Path(os.environ["FL_ARCHIVE"]).read_bytes())
        def installed_programs():
            hashes={}
            for role in ("download","fetch","cloud"):
                path=exe.with_name("ferrylight-"+role)
                assert path.is_file() and not path.is_symlink()
                hashes[role]=sha(path.read_bytes())
                check=subprocess.run([path,"--package-id"],stdin=subprocess.DEVNULL,capture_output=True,timeout=5,check=True)
                assert not check.stderr and check.stdout==f"fl-role-v1-ferrylight-{role} fl-package-v1-{archive}\n".encode()
            return hashes
        original_install=installed_programs()
        # Real executable and altered peers, before a credential or peer is used.
        with tempfile.TemporaryDirectory(dir=root) as mixed:
            directory=Path(mixed)
            for role in original_install:
                peer=exe.with_name("ferrylight-"+role)
                shutil.copyfile(peer,directory/peer.name)
                (directory/peer.name).chmod(0o700)
            for role in ("cloud","fetch"):
                selected=directory/("ferrylight-"+role)
                content=selected.read_bytes()
                for replacement in (content.replace(archive.encode(),b"0"*64),
                              (directory/("ferrylight-fetch" if role=="cloud" else "ferrylight-cloud")).read_bytes()):
                    selected.write_bytes(replacement)
                    rejected=subprocess.run([directory/"ferrylight-download","gateway"],cwd=mixed,
                                           stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
                    assert (rejected.returncode,rejected.stdout,rejected.stderr)==(2,b"",b"Inconsistent Ferrylight installation\n")
                selected.write_bytes(content)
        reference=Path(os.environ["FL_INSTALLED_OPTIONS"]).with_name("automation-reference.json").read_bytes()
        from automation_study import sync,report
        user,password,code=sample()
        def begin(behavior):
            global case,mode
            case,mode=rnd(),behavior
        def calls():
            assert not errors
            return [[method,path.rsplit("/",1)[1],status] for ident,method,host,path,status in events if ident==case]
        observations=installed(exe,ca,key,server.server_port,root,begin,calls,confidential)
        server.shutdown()
        launcher=exe.with_name("ferrylight-download")
        observations.update(sync(launcher))
        assert installed_programs()==original_install
        data=report(observations,original_install["download"])
        data.update(archive=archive,cloud=original_install["cloud"],fetch=original_install["fetch"],reference=sha(reference))
        Path(os.environ["FL_INSTALLED_OPTIONS"]).with_name("automation-installed.json").write_text(
            json.dumps(data))
        sys.exit(0)
    if android:
        import time
        case,mode=rnd(),"android"
        out=Path(sys.argv[2])
        import network
        user,password,code=profile+"@example.invalid","fixture-"+profile,"123456"
        used=123
        jpeg=network.JPEG[:2]+b"\xff\xfe\x00\x22"+rnd().encode()+network.JPEG[2:]
        root=out.parent
        nonce=rnd()
        (root/source_name).write_bytes(jpeg)
        (root/"local.json").write_text(json.dumps(dict(profile=profile,nonce=nonce,port=server.server_port,
            record=record,removed=removed,tag=tag,used=used,master=master,digest=sha(payload),group=new,
            uploaded=sha(jpeg),size=len(jpeg),asset=asset)))
        (out.parent/"peer.pem").write_bytes(ca.read_bytes())
        (out.parent/"port").write_text(str(server.server_port))
        for _ in range(1200):
            if (out.parent/"done").exists():
                break
            time.sleep(1)
        server.shutdown()
        assert not errors and token and cookie and trusted
        assert (root/"done").exists()
        assert received==[sha(jpeg)] and len(committed)==2
        assert registrations==[[case,sha(new.encode()),sha((master+asset).encode()),sha(jpeg)]]
        assert readbacks==[[case,sha((master+asset).encode()),sha(jpeg)]]*2
        assert index_checks==[[case,True]]
        assert favorite and writes==[[case,"CPLAsset","isFavorite",1]]
        assert [x[1] for x in observed]==[None,None,sha(tokens[0].encode()),sha(tokens[1].encode()),sha(tokens[2].encode())]
        assert all(row[0]==case for row in events)
        endpoints=[e[3].split("/")[-1]+":"+str(e[4]) for e in events]
        evidence=dict(nonce=nonce,requests=endpoints,ranges=ranges,media=sha(payload),size=len(payload),upload=received,
                      checks=[r[-1] for r in readbacks],writes=len(writes),registrations=len(registrations),
                      cursors=[None if h is None else [sha(t.encode()) for t in tokens].index(h) for _,h in observed])
        (root/"server.json").write_text(json.dumps(evidence))
        sys.exit(0)
    fixture = subprocess.run([exe,"--mobile","fixtures","sample"],cwd=root,capture_output=True,check=True)
    photo = (root/"sample"/fixture.stdout.decode().strip()).read_bytes()
    shutil.rmtree(root/"sample")
    thumb_bytes=photo
    jpeg = photo[:2]+b"\xff\xfe\x00\x22"+rnd().encode()+photo[2:]
    (root/"new.jpg").write_bytes(jpeg)
    credentials = user+"\n"+password+"\n"
    login = credentials+code+"\n"

    contracts=[]
    commands=[]
    streams=[]
    prompts=[]
    # These forms must not enter the protected Direct transport. No
    # credentials or response fixture are supplied to either process.
    local=[]
    before=len(events)
    with tempfile.TemporaryDirectory(dir=root) as w:
        pipe_dir=Path(w)/"media"
        pipe_dir.mkdir()
        (pipe_dir/"ferrylight-live-a.jpg").write_bytes(jpeg)
        for args in (["--help"],["live-check","--write","media"]):
            trial=subprocess.run([exe,"--mobile",*args],cwd=w,input=b"WRITE\n",capture_output=True,timeout=10)
            assert not events[before:] and list(Path(w).iterdir())==[pipe_dir]
            assert [file_sha(p) for p in pipe_dir.iterdir()]==[sha(jpeg)]
            local.append([args,trial.returncode,sha(trial.stdout),sha(trial.stderr)])
        assert local==[[["--help"],0,sha(Path("src/bin/mobile-help.txt").read_bytes()),sha(b"")],
                       [["live-check","--write","media"],2,sha(b""),sha(b"An interactive terminal is required for hidden password and 2FA input.\n")]]
    def command_evidence(p,reply):
        # Record only CLI verbs, switches and operand positions. No titles,
        # vault names, URLs, tags or values from stderr are published.
        assert p.args[1:3]==["--mobile","--local-ca"] and p.args[4]=="--port"
        syntax=" ".join(x if x.startswith("--") or x in ("session","login","status","refresh","logout","live-check","contract-check")
                        else "_" for x in p.args[6:])
        if reply is not None:
            assert p.stdout.endswith(b"\n") and p.stdout.count(b"\n")==1
            shape=[reply[k] for k in ("ok","stage","codeAccepted","authenticated")]
        else:
            assert p.stdout==b""
            shape=None
        commands.append([case,syntax,p.returncode,shape,sha(p.stderr)])
        streams.append([case,sha(p.stdout),sha(p.stderr)])

    def run(name, args, expected, stage, stdin="", behavior="", accepted=False, account=profile, *, expected_ok=None, expected_authenticated=None):
        global case, mode
        case, mode = rnd(), behavior
        env = os.environ.copy()
        env["PATH"]="/nonexistent"
        if mode == "disconnected":
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path="+str(root/"absent")
        elif mode == "lost-store":
            alias.symlink_to(bus.split(",",1)[0].split("=",1)[1])
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path="+str(alias)
        command=[exe,"direct","--local-ca",ca,"--port",str(server.server_port),account,*args]
        if name=="dual-ok":
            command=[exe,"--mobile","--local-ca",ca,"--port",str(server.server_port),"live-check","--write-live",*args[2:],"--confirm-write","--profile",account]
        if name.startswith("mobile-"):
            command=[exe,"--mobile","--local-ca",ca,"--port",str(server.server_port),*args,"--profile",account]
        if name=="session-alias":
            command=[exe,"--local-ca",ca,"--port",str(server.server_port),*args,"--profile",account]
        if name in ("mobile-no-session","mobile-movie-repeat","mobile-login-alias"):
            command=command[:-2]
        if name in ("mobile-unconfirmed","mobile-over-limit","mobile-no-consent","mobile-mismatch"):

            p=subprocess.run(command,env=env,cwd=root,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
            assert p.returncode==2 and not p.stdout and p.stderr.startswith(b"Usage:") and not errors
            confidential(p.stderr)
            command_evidence(p,None)
            cases.append([case,name,p.returncode,None,None,None,None])
            files.append([case, sorted(file_sha(x) for x in root.rglob("*") if x not in (ca,key) and not x.is_dir())])
            return
        if name=="cancel-stream":
            with subprocess.Popen([exe,"direct","--local-ca",ca,"--port",str(server.server_port),account,*args],
                    env=env,cwd=root,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                try:
                    assert started.wait(20)
                    p.terminate()
                    assert p.communicate(timeout=10)==(b"",b"") and p.returncode==-15
                finally:
                    release.set()
                    if p.poll() is None:
                        p.kill()
            assert not committed and not received
            cases.append([case,name,p.returncode,None,None,None,None])
            files.append([case, sorted(file_sha(x) for x in root.rglob("*") if x not in (ca,key) and not x.is_dir())])
            return
        if name=="closed-output":
            r,w=os.pipe()
            os.close(r)
            with os.fdopen(w,"wb") as stream:
                p=subprocess.run([exe,"direct","--local-ca",ca,"--port",str(server.server_port),account,*args],
                    env=env,cwd=root,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.PIPE,timeout=20)
            assert not errors and not p.stderr and p.returncode==1
            cases.append([case,name,p.returncode,None,None,None,None])
            files.append([case, sorted(file_sha(x) for x in root.rglob("*") if x not in (ca,key) and not x.is_dir())])
            return
        if name=="mobile-login":
            terminal,slave=pty.openpty()
            try:
                with subprocess.Popen(command,env=env,cwd=root,stdin=slave,stdout=subprocess.PIPE,stderr=slave) as child:
                    try:
                        for prompt,value in [(b"Apple ID",user),(b"Password",password),(b"Verification code",code)]:
                            line=b""
                            while not line.endswith(b": "):
                                assert select.select([terminal],[],[],15)[0]
                                line+=os.read(terminal,512)
                                assert len(line)<1024
                            assert line.strip()==prompt+b":" and not (termios.tcgetattr(slave)[3] & termios.ECHO)
                            prompts.append([case,sha(line.strip()),bool(termios.tcgetattr(slave)[3] & termios.ECHO)])
                            os.write(terminal,value.encode()+b"\n")
                        output=child.communicate(timeout=20)[0]
                        assert termios.tcgetattr(slave)[3] & termios.ECHO
                        assert not os.read(terminal,512).strip()
                        p=subprocess.CompletedProcess(command,child.returncode,output,b"")
                    finally:
                        if child.poll() is None: child.kill()
            finally:
                os.close(terminal)
                os.close(slave)
        else:
            p = subprocess.run(command,env=env,cwd=root, input=stdin.encode(), capture_output=True, timeout=360 if mode=="big" else 20)
        assert not errors,(name,"peer")
        check_cursors(p.stdout+p.stderr)
        assert not p.stderr,(name,"unexpected stderr")
        assert all(s.encode() not in p.stdout for s in (user,password,code,flow,trust,label,album_cursor,*tokens,token or "-",cookie or "-") if s != "-"),(name,"confidentiality")
        confidential(p.stdout+p.stderr)
        reply = json.loads(p.stdout)
        check_changes(reply)
        if name.startswith("mobile-"):
            command_evidence(p,reply)
        if args[0]=="contract-check":
            assert p.stdout.count(b"\n")==1
            shape=reply.get("httpTrace",reply["shape"])
            if reply["step"]=="index":
                fields=["validate HTTP 200","validate dsInfo.dsid: string","validate webservices.ckdatabasews.url: string",
                        "validate webservices.photosupload.url: string"]
                if "schema" in reply:
                    fields.insert(0,"records/query records: "+reply["schema"]["records"])
                assert reply["shape"]==fields,name
            steps=[r[4] for r in events if r[0]==case and r[4] is not None]
            assert [int(r.split(" HTTP ")[1]) for r in shape]==steps
            contracts.append([case,reply["status"],reply["exitCode"],reply["step"],reply["reason"],shape,sha(p.stderr),reply.get("schema")])
        if "localCleared" in reply:
            assert type(reply["localCleared"]) is bool
            outcomes.append([case,reply["localCleared"],reply["remote"]])
        if args[0]=="login" and not expected:
            stored=subprocess.run(["secret-tool","lookup","application","ferrylight-direct",
                "scope",sha(ca.read_bytes())+"-"+str(server.server_port),"profile",account],
                capture_output=True,check=True,timeout=10)
            confidential(stored.stdout+stored.stderr)
            assert json.loads(stored.stdout)["owner"]==owner and json.dumps(code).encode() not in stored.stdout
        # Delivery precedes the final cursor save. A late failure needs a
        # separate explicit expectation in both the driver and the audit.
        if expected_ok is None:
            expected_ok = expected == 0
        assert type(expected_ok) is bool and reply["ok"] is expected_ok, name
        assert type(accepted) is bool and reply["codeAccepted"] is accepted, name
        assert (p.returncode,reply["stage"]) == (expected,stage), (name,p.returncode,reply["stage"])
        if expected_authenticated is None:
            expected_authenticated = (not expected and stage not in ("logout","local-logout") or stage in ("add-member","indexing","thumbnail","seek","audit","selection","approval","local-copy","verify-original","face","records/query","copy","reserve","commit","commit-uncertain","write-uncertain","pending-review","source","download","records/lookup","quota","participants","changes/zone","records/modify") and bool(expected))
        assert type(expected_authenticated) is bool and reply["authenticated"] is expected_authenticated, name
        cases.append([case,name,p.returncode,reply["stage"],reply["codeAccepted"],reply["authenticated"],reply["ok"]])
        files.append([case, sorted(file_sha(x) for x in root.rglob("*") if x not in (ca,key) and not x.is_dir())])
        return reply

    run("mobile-login",["session","login"],0,"login",accepted=True)
    if race:
        import retention_race

        def session():
            assert trusted
            return owner, cookie, flow, cloud

        def second_login(distinct, moved):
            global owner, cloud
            if distinct:
                owner = other
            if moved:
                cloud = "p98-ckdatabasews.icloud.com"
            second = rnd()
            run("mobile-second", ["session","login"], 0, "login", credentials, "trusted", account=second)
            return second, session()

        def begin_race():
            global mode
            mode = "policy-pair-race"

        try:
            retention_race.check(sys.argv[3], exe, ca, server, profile, root, session(), second_login, begin_race, confidential, errors)
        finally:
            server.shutdown()
            server.server_close()
        sys.exit(0)

    if len(sys.argv)==3 and sys.argv[2] in ("--options","--backup-review","--backup-inode","--backup-controls"):
        from option_installed import collect
        def start(behavior):
            global case,mode
            case,mode=rnd(),behavior
            return case
        def trace():
            assert not errors
            return [[method,path.split("/")[-1]+("/cn" if host.endswith(".cn") else ""),status] for ident,method,host,path,status in events if ident==case]
        cmd=[exe.with_name("ferrylight-download"),"direct","--local-ca",ca,"--port",str(server.server_port),
             "--username",profile,"--auth-only"]
        start("matrix-denied")
        denied=subprocess.run([*cmd,"--adp-web-access"],cwd=root,input=b"",capture_output=True,timeout=15)
        assert denied.returncode==1 and json.loads(denied.stdout)==dict(index=1,ok=False)
        assert [r[1] for r in trace()]==["validate","requestWebAccessState"]
        for wrong in (["--domain","example.invalid"],["--domain","cn.example.invalid"],["--password","unsafe"],["--password","-","--watch-with-interval","1"],
                      ["--password","-","--password-provider","keyring"],["--mfa-no-auto-push"]):
            start("never")
            bad=subprocess.run([*cmd,*wrong],cwd=root,input=b"",capture_output=True,timeout=10)
            assert bad.returncode==2 and not bad.stdout and bad.stderr==b"Invalid direct options\n" and not trace()
        import review_backup
        review_args=(exe,ca,server,profile,root,start,trace,confidential,other)
        if sys.argv[2]=="--backup-controls":
            import review_controls
            review_controls.check(*review_args)
            review_backup.check(*review_args,migrate=review_controls.legacy)
            import retention_pending
            def move_service():
                global cloud
                cloud = ("p98" if cloud.startswith("p99-") else "p99") + "-ckdatabasews.icloud.com"
            retention_pending.check(*review_args, move_service)
            print("review controls complete",flush=True)
        elif sys.argv[2]!="--backup-inode":
            review_backup.check(*review_args)
        if sys.argv[2]=="--backup-inode" or os.getenv("REQUIRE_INODE_REUSE")=="1":
            review_backup.check(*review_args,recycle=True)
        if sys.argv[2]!="--options":
            server.shutdown()
            sys.exit(0)
        import policy_direct
        matched=policy_direct.collect(exe,ca,server.server_port,profile,root,start,trace,confidential,server,other)
        import policy_runs,network
        policies=True
        payload=network.JPEG
        video=Path(__file__).with_name('pattern.mp4').read_bytes()
        report=policy_runs.run(exe.with_name("ferrylight-download"),ca,server.server_port,profile,root,start,trace,
                               confidential,subject,record,payload,video,kept)
        Path(os.environ["FL_INSTALLED_OPTIONS"]).with_name("policies.json").write_text(json.dumps(report))
        policies=False
        import policy_edges
        def edge_login():
            global edge_profile
            edge_profile=rnd()
            run("mobile-login",["session","login"],0,"login",accepted=True,account=edge_profile)
            return edge_profile
        import public_backup
        public_backup.verify_messages(exe)
        matched["public"]=public_backup.installed(exe)
        matched["edges"]=policy_edges.installed(exe,ca,server.server_port,edge_login(),root,start,trace,confidential,server,other,edge_login)
        Path(os.environ["FL_INSTALLED_OPTIONS"]).with_name("policy-installed.json").write_text(json.dumps(matched))
        def fresh(report,binary):
            global user,password,code
            import option_fresh
            user,password,code=option_fresh.sample()
            return option_fresh.collect(report,ca,key,(binary,server.server_port,start,trace,confidential))
        # The single-account peer rotates its cookie at each login.
        collect(exe,ca,key,server.server_port,edge_profile,start,trace,login,confidential,fresh)
        server.shutdown()
        sys.exit(0)
    run("mobile-status",["session","status"],0,"restore")
    run("session-alias",["session","status"],0,"restore")
    run("mobile-refresh",["session","refresh"],0,"renew")
    run("mobile-relogin",["live-check","--relogin"],0,"relogin",login,"rechallenge",accepted=True)
    run("mobile-trusted",["live-check","--relogin"],0,"relogin",credentials,"trusted-again")
    run("mobile-wrong-user",["live-check","--relogin"],1,"vault",rnd()+"@example.invalid\n","never")
    account_report=run("mobile-storage",["live-check","--storage"],0,"quota",behavior="categories")
    summary=dict(verifiedEndpoints=2,used=used,total=10000,almostFull=True,overQuota=False,free=10000-used,full=False,categoryBytes=[used,0],familyBytes=[used])
    witness("mobile-storage",summary,{k:account_report[k] for k in summary})
    run("mobile-storage-bad",["live-check","--storage"],1,"quota",behavior="repeated-category")
    run("mobile-storage-drift",["live-check","--storage"],1,"quota",behavior="quota-drift")
    full=run("mobile-full",["live-check","--storage"],0,"quota",behavior="no-room")
    assert full["full"] is True and full["free"]==0 and full["categoryBytes"]==[]
    # Observe the installed launcher independently of the compatibility harness.
    launcher=exe.with_name("ferrylight-download")
    options=[]
    profile_runs=[]
    controls=[]
    def exercise_ui(proc,decision=None):
        assert select.select([proc.stdout],[],[],10)[0]
        address=proc.stdout.readline().decode().strip()
        assert re.fullmatch(r"http://127[.]0[.]0[.]1:[0-9]{1,5}",address)
        def request(path,expected,body=None,origin=address):
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1",int(address.rsplit(":",1)[1]),timeout=5)) as conn:
                conn.request("GET" if body is None else "POST",path,body,
                    headers={"Origin":origin,"Content-Type":"application/x-www-form-urlencoded"})
                response=conn.getresponse()
                data=response.read()
                assert response.status==expected and response.getheader("Cache-Control")=="no-store"
                assert all(x.encode() not in data for x in (user,password,profile,cookie,label))
                controls.append([case,path,response.status])
                return data
        if decision:
            assert json.loads(request("/status",200))=={"status":"waiting"}
            page=request("/",200)
            assert b"only in the terminal" in page and b"<input" not in page
            token=re.search(rb'name="approve" value="([A-Za-z0-9_-]+)"',page)[1]
            request("/",403,b"approve="+token,"http://example.invalid")
            request("/",403,b"approve="+b"x"*len(token))
            request("/password",403,b"approve="+token)
            request("/",200,decision.encode()+b"="+token)
            return
        out=b""
        for cycle,action in enumerate(("resume","cancel"),1):
            assert select.select([proc.stdout],[],[],10)[0]
            out+=proc.stdout.readline()
            state=json.loads(request("/status",200))
            assert state==dict(status="idle",cycles=cycle,profiles=[dict(status="idle",cycles=cycle)])
            html=request("/",200)
            csrf=re.search(rb'name="resume" value="([A-Za-z0-9_-]+)"',html)[1]
            assert json.loads(request("/api/activity",200))==dict(total=0,files=[])
            request("/",403,b"cancel="+csrf,"http://example.invalid")
            request("/",403,b"cancel="+b"x"*len(csrf))
            request("/",200,action.encode()+b"="+csrf)
        return out

    def invocation(args,watch=False,secret=None):
        env=os.environ.copy()
        env["PATH"]="/nonexistent"
        with subprocess.Popen([launcher,*args],cwd=root,env=env,stdin=subprocess.PIPE if secret else subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            try:
                if watch in ("approve","cancel"):
                    exercise_ui(proc,watch)
                    out,err=proc.communicate(input=secret.encode() if secret else None,timeout=25)
                elif watch=="ui":
                    before=exercise_ui(proc)
                    out,err=proc.communicate(timeout=10)
                    out=before+out
                elif watch:
                    assert select.select([proc.stdout],[],[],15)[0]
                    before=proc.stdout.readline()
                    assert before and proc.poll() is None
                    assert select.select([proc.stdout],[],[],15)[0]
                    before+=proc.stdout.readline()
                    assert proc.poll() is None
                    proc.terminate()
                    out,err=proc.communicate(timeout=10)
                    out=before+out
                else:
                    out,err=proc.communicate(input=(secret+"\n").encode() if secret else None,timeout=25)
            finally:
                if proc.poll() is None:
                    proc.kill()
        confidential(out+err)
        assert all(x.encode() not in out+err for x in (user,password,profile,cookie,label))
        return proc.returncode,out,err

    def profiles(name,flags,expected,rows,stderr=b"",behavior="",watch=False,notice=None,secret=None):
        global case,mode
        case,mode=rnd(),behavior
        if watch in ("approve","cancel","ui"):
            flags=[*flags,"--print-webui-url"]
        status,out,err=invocation(["direct","--local-ca",ca,"--port",str(server.server_port),*flags],watch,secret)
        actual=[json.loads(line) for line in out.splitlines()]
        assert (status,actual,err)==(expected,rows,stderr),name
        count=notice.read_bytes().count(b"event\n") if notice and notice.exists() else 0
        assert count==int(name=="notify")
        profile_runs.append([case,name,status,sha(out),sha(err),count])
        cases.append([case,name,status,"profiles",False,False,None])
        files.append([case,sorted(file_sha(x) for x in root.iterdir() if x not in (ca,key))])

    start_events=len(events)
    for group in json.loads(Path("clients/options.json").read_text()).values():
        for item in group:
            case=rnd()
            flag=next(f for f in item["flags"] if f.startswith("--"))
            switch=item.get("action")=="store_true"
            arg=flag+"="+rnd() if switch else flag
            status,out,err=invocation(["gateway",arg])
            message="ignored explicit argument '<redacted>'" if switch else "expected one argument"
            assert (status,out,err)==(2,("argument "+"/".join(item["flags"])+": "+message+"\n").encode(),b""),flag
            options.append([case,flag,status,sha(out),sha(err)])
    assert len(events)==start_events and len(options)==66
    session_options=["-u",profile,"--auth-only"]
    first={"index":1,"ok":True}
    progress=b"1/1 profiles checked\n"
    libraries=[dict(name=zone,database="private"),dict(name="SharedSync",database="shared")]
    listing=["-u",profile,"--list-libraries"]
    profiles("zones",listing,0,[dict(first,libraries=libraries)],progress)
    for reason in ("clash","no-owner"):
        profiles(reason,listing,1,[dict(index=1,ok=False)],progress,reason)
    profiles("baseline",session_options,0,[first],progress)
    prompt=[*session_options,"--password-provider","console","--mfa-provider","console","--mfa-no-auto-push"]
    profiles("reauth-many",[*prompt,"-u",rnd()],2,[],b"Invalid direct options\n")
    profiles("reauth-repeat",[*prompt,"--watch-with-interval","1"],2,[],b"Invalid direct options\n")
    profiles("reauth-owner",prompt,1,[dict(index=1,ok=False)],progress,"never",secret=rnd()+"@example.invalid")
    profiles("reauth-challenge",prompt,0,[first],progress,"rechallenge",secret=login.rstrip("\n"))
    profiles("reauth-trusted",prompt,0,[first],progress,"trusted-again",secret=credentials.rstrip("\n"))
    approval=[*prompt,"--webui-api","--webui-host","127.0.0.1"]
    profiles("login-cancel",approval,130,[],watch="cancel")
    profiles("login-approve",approval,0,[first],progress,"rechallenge",watch="approve",secret=login)
    profiles("reauth-reopen",session_options,0,[first],progress)
    profiles("quiet",[*session_options,"--no-progress-bar"],0,[first])
    profiles("errors-only",[*session_options,"--log-level","error"],0,[first])
    profiles("invalid-ui",[*session_options,"--webui-api"],2,[],b"Invalid direct options\n")
    profiles("public-ui",[*session_options,"--watch-with-interval","60","--webui-api","--webui-host","0.0.0.0"],2,[],b"Invalid direct options\n")
    profiles("ui",[*session_options,"--watch-with-interval","60","--webui-api","--webui-host","127.0.0.1"],130,[first,first],progress*2,watch="ui")
    profiles("check",[*session_options,"--password-provider","keyring","--domain","com"],0,[first],progress)
    profiles("profiles",["--username",rnd(),*session_options,"--log-level","error"],1,[{"index":1,"ok":False},{"index":2,"ok":True}])
    profiles("duplicate",[*session_options,"-u",profile],2,[],b"Invalid direct options\n")
    profiles("conflict",[*session_options,"--list-albums"],2,[],b"Invalid direct options\n")
    profiles("watch",[*session_options,"--no-progress-bar","--watch-with-interval","1"],130,[first,first],watch=True)
    times=[t for k,t in validations if k==case]
    assert len(times)==2 and 10**9<=times[1]-times[0]<10**10
    interval=[case,times[1]-times[0]]
    profiles("restart",session_options,0,[first],progress)
    first_session=(owner,user,password,token,cookie,flow,trust)
    second_profile=rnd()
    owner,user,password=other,rnd()+"@example.invalid",rnd()
    run("mobile-second",["session","login"],0,"login",user+"\n"+password+"\n","trusted",account=second_profile)
    second_cookie=cookie
    owner,user,password,token,cookie,flow,trust=first_session
    assert second_cookie!=cookie
    profiles("two-profiles",[*session_options,"-u",second_profile,"--no-progress-bar"],0,[first,{"index":2,"ok":True}],behavior="two-profiles")
    run("mobile-forget-second",["session","logout"],0,"local-logout",account=second_profile)
    with tempfile.TemporaryDirectory() as work:
        script=Path(work)/"notice"
        marker=Path(work)/"seen"
        import shlex
        script.write_text("#!/bin/sh\n[ \"$#\" = 0 ] && [ -z \"$DBUS_SESSION_BUS_ADDRESS\" ] || exit 1\necho event >> "+shlex.quote(str(marker))+"\n")
        script.chmod(0o700)
        opted=[*session_options,"--notification-script",str(script)]
        profiles("owner-mismatch",opted,1,[{"index":1,"ok":False}],progress,"switch",notice=marker)
        profiles("notify",opted,1,[{"index":1,"ok":False,"notified":True}],progress,"profile-expired",notice=marker)
        assert marker.read_bytes()==b"event\n"
    from local_notices import sink
    notices=[]
    mail_times=[]
    def exercise_mail():
        with sink(ca,key) as (seen,flags,auth_flags,secret,reject,times):
            guard(secret.encode())
            def mail(name,options,status,result,expected,behavior="",secret=None):
                seen.clear()
                stderr=b"Invalid direct options\n" if status==2 else progress
                profiles(name,[*session_options,*options],status,result,stderr,behavior,secret=secret)
                assert seen==expected,name
                notices.append([case,seen.copy()])
            expired=[dict(index=1,ok=False,notified=True)]
            mail("mail-off",[],1,[dict(index=1,ok=False)],[],"profile-expired")
            mail("mail-ready",flags,0,[first],[])
            mail("mail-owner",flags,1,[dict(index=1,ok=False)],[],"switch")
            mail("mail-plain",flags+["--smtp-no-tls"],1,expired,[["message",False,False]],"profile-expired")
            mail("mail-tls",flags,1,expired,[["message",True,False]],"profile-expired")
            mail("mail-accepted",flags+auth_flags,1,expired,[["auth",True],["message",True,True]],"profile-expired",secret)
            mail("mail-denied",flags+auth_flags,1,[dict(index=1,ok=False,notified=False)],[["auth",False]],"profile-expired",rnd())
            for scenario,statuses in (("retry",[451]),("persistent",[451,451]),("permanent",[550]),("unknown",[0])):
                times.clear()
                reject.extend(statuses)
                expected=[]
                for status in statuses:
                    expected.extend([["auth",True],["refused",True,True,status]])
                if scenario=="retry":
                    expected.extend([["auth",True],["message",True,True]])
                mail("mail-"+scenario,flags+auth_flags+["--smtp-retry"],1,[dict(index=1,ok=False,notified=scenario=="retry")],
                     expected,"profile-expired",secret)
                assert not reject and len(times)==len(expected)//2
                if len(times)==2:
                    assert 10**9<=times[1]-times[0]<10**10
                    mail_times.append([case,times[1]-times[0]])
            for reason,args in (("unencrypted",flags+auth_flags+["--smtp-no-tls"]),("host",[flags[0],"0.0.0.0",*flags[2:]]),
                                ("recipient",flags[:-1]+["to@example.invalid\r\nCc: user@example.invalid"]),
                                ("partial",flags[2:])):
                mail("mail-"+reason,args,2,[],[])
    exercise_mail()
    assert flags==dict(isHidden=0,isDeleted=0)
    common={"codeAccepted","authenticated","ok","stage"}
    report=run("mobile-albums",["live-check","--albums"],0,"albums")
    witness("mobile-albums",sorted(common|{"zones","visibility","fieldTypes","albums","collections","reset"}),sorted(report))
    assert set(report)==common|{"zones","visibility","fieldTypes","albums","collections","reset"} and report["albums"][album]==[subject,record]
    assert report["visibility"]=={album:dict(indexed=2,outsideIndex=0)}
    profiles("installed-albums",["--list-albums","--library",zone,"-u",profile],0,[dict(first,albums=report["albums"],collections=report["collections"])],progress)
    witness("installed-albums",profile_runs[-1][3],sha((json.dumps(dict(first,albums=report["albums"],collections=report["collections"]),separators=(",",":"))+"\n").encode()))
    report=run("mobile-people",["live-check","--people"],0,"people")
    witness("mobile-people",sorted(common|{"zones","fieldTypes","persons","people","memories","reset"}),sorted(report))
    assert set(report)==common|{"zones","fieldTypes","persons","people","memories","reset"} and report["people"][person]==sorted([face,extra])
    probe=["contract-check","--session",profile]
    run("mobile-offset",["live-check"],1,"seek",behavior="probe-offset")
    for phase in ("live","live-repeat"):
        live=run("mobile-"+phase,["live-check"],0,"live-check",behavior="probe-"+phase)
        assert set(live)==common|{"indexSummary","ranges","libraries","snapshot","albumSummary","albumCount","changes","reset","thumbnail"}
        expected=dict(libraries=libraries,snapshot=5,indexSummary=dict(pages=2,requests=5,duplicateIds=0,images=4,videos=1,live=1,heic=1,missingFingerprint=2),
            ranges={k:dict(offset=1024,bytes=len(b[1024:2048]),sha256=sha(b[1024:2048])) for k,(_,_,b) in samples.items()},albumCount=1,albumSummary=dict(folders=1,members=2,indexed=2),changes={removed:None} if phase=="live" else {},
            reset=False,thumbnail=dict(bytes=len(photo),sha256=sha(photo)))
        witness("mobile-"+phase,expected,{k:live[k] for k in expected})
    report=run("mobile-contract",probe,0,"contract",behavior="probe-ok")
    witness("mobile-contract",dict(snapshot=2,thumbnail=dict(bytes=len(photo),sha256=sha(photo))),
            dict(snapshot=report["snapshot"],thumbnail=report["thumbnail"]))
    assert set(report)==common|{"snapshot","thumbnail","schema","status","exitCode","step","reason","shape"} and report["snapshot"]==2
    assert report["thumbnail"]==dict(bytes=len(photo),sha256=sha(photo))
    run("mobile-expired",probe,4,"account",behavior="probe-denied")
    run("mobile-rate",probe,5,"validate",behavior="probe-rate")
    changed=run("mobile-type",probe,3,"records/query",behavior="probe-type")
    assert "asset.assetDate.string" in changed["schema"]["fields"] and "asset.assetDate.string" not in report["schema"]["fields"]
    refreshed=run("mobile-renewed",probe,0,"contract",behavior="probe-renew")
    assert refreshed["schema"]==report["schema"] and "reauthRequired" not in refreshed
    run("mobile-offline",probe,5,"validate",behavior="probe-offline")
    run("mobile-cut",probe,5,"records/query",behavior="probe-cut")
    run("mobile-malformed",probe,3,"records/query",behavior="probe-malformed")
    run("mobile-unavailable",probe,5,"records/query",behavior="probe-unavailable")
    for failure in ("date","size","token","name","ref"):
        run("mobile-"+failure,probe,3,"records/query",behavior="probe-"+failure)
    for failure in ("ignore","range","prefix"):
        run("mobile-"+failure,probe,3,"thumbnail",behavior="probe-"+failure)
    run("mobile-private",probe,3,"thumbnail",behavior="probe-private")
    run("mobile-bad",probe+["--upload","new.jpg",new,sha(jpeg),"--confirm-write"],3,"thumbnail",behavior="probe-bad")
    assert not received and not committed
    create=["live-check","--album-create",folder,rnd(),"--confirm-write"]
    for phase in ("create","repeat-create"):
        assert run("mobile-"+phase,create,0,"collection",label+"\n","album-write")["id"]==created
    recovery=["live-check","--album-create",folder,rnd(),"--since-stdin","--confirm-write"]
    for phase in ("many","gone"):
        run("mobile-since-"+phase,recovery,1,"changes/zone",label+"\n"+album_cursor+"\n","since-"+phase)
    found=run("mobile-since",recovery,0,"collection",label+"\n"+album_cursor+"\n","since-ok")
    assert found["id"]==created and len(edits)==1
    assert run("mobile-bound",recovery[:-2]+["--confirm-write"],0,"collection",label+"\n","album-write")["id"]==created
    add=["live-check","--album-add",created,record,"--confirm-write"]
    for phase in ("attach","repeat-attach"):
        run("mobile-"+phase,add,0,"membership",behavior="album-write")
    assert set(links)=={created,relation} and len(edits)==2
    create_folder=["live-check","--folder-create",rnd(),"--confirm-write"]
    for phase in ("folder","repeat-folder"):
        assert run("mobile-"+phase,create_folder,0,"collection",label+"\n","album-write")["id"]==subfolder
    batch=["live-check","--album-add",created,record,second,third,"--confirm-write"]
    for reason,ids in (("duplicates",[record,record]),("self",[record,created])):
        run("mobile-"+reason,["live-check","--album-add",created,*ids,"--confirm-write"],1,"add-member",behavior="album-write")
    assert len(links)==3 and len(edits)==3
    run("mobile-over-limit",["live-check","--album-add",created,*[rnd() for _ in range(65)],"--confirm-write"],2,None)
    partial=run("mobile-partial",batch,1,"records/lookup",behavior="album-partial")
    assert partial["completed"]==2 and len(links)==4
    for phase in ("resume-batch","repeat-batch"):
        result=run("mobile-"+phase,batch,0,"membership",behavior="album-write")
        assert result["completed"]==3 and len(links)==5
        assert set(links)=={created,subfolder,*(k+"-IN-"+created for k in (record,second,third))}
    run("mobile-logout",["session","logout"],0,"local-logout")
    run("mobile-empty",["session","status"],1,"vault")
    run("mobile-no-session",probe,4,"vault")
    run("mobile-login-alias",["login",profile],0,"login",user+"\n"+password+"\n","trusted")
    run("mobile-clear-alias",["session","logout"],0,"local-logout")
    run("empty",["restore"],1,"vault")
    for failure in ("rate","redirect","adp"):
        run(failure,["login"],1,"account" if failure=="adp" else "init",login,failure)
    run("bad-password",["login"],1,"complete",user+"\n"+rnd()+"\n")
    run("cancel",["login"],130,"code",credentials)
    run("wrong",["login"],1,"verify",credentials+"000000\n")
    run("expired",["login"],1,"verify",login,"expired")
    run("deny",["login"],1,"trust",login,"deny",True)
    run("pending",["login"],1,"account",login,"pending",True)
    run("uncommitted",["restore"],1,"vault")
    run("device",["login","--resend"],0,"login",login,accepted=True)
    run("no-service",["restore"],1,"vault",behavior="disconnected")
    run("foreign",["restore"],1,"vault",account=rnd())
    run("switch",["restore"],1,"validate",behavior="switch")
    run("restore",["restore"],0,"restore")
    run("unavailable",["renew"],1,"account",behavior="timeout")
    previous = cookie
    run("renew",["renew"],0,"renew")
    assert previous != cookie
    run("rotated",["restore"],0,"restore")
    run("invalid-quota",["account"],1,"quota",behavior="invalid-quota")
    result = run("quota",["account"],0,"quota")
    assert result["total"] == 10000 and result["used"] == used and result["familyBytes"]==[used]
    run("missing-person",["account","--shared",*shared],1,"participants",behavior="no-identity")
    summary=run("shared",["account","--shared",*shared],0,"participants")
    assert summary["participantCount"]==2 and summary["used"]==used
    download = ["download",zone,record,"image.bin"]
    run("corrupt",download+["0"*64],1,"download",behavior="media")
    run("bytes",download+[sha(payload)],0,"download",behavior="media")
    assert (root/"image.bin").read_bytes() == payload
    run("exists",download+[sha(payload)],1,"download",behavior="media")
    live=["download",zone,record,"pair.jpg",sha(payload),"--motion",sha(video)]
    run("cut",live,1,"download",behavior="cut")
    assert not (root/"pair.jpg").exists() and not (root/"pair.jpg.mov").exists()
    run("bad-range",live,1,"download",behavior="bad-range")
    # Recreate an interrupted two-link publication with the original staged inode.
    photo_part,=[f for f in root.glob(".direct-*.part") if f.read_bytes()==payload]
    os.link(photo_part,root/"pair.jpg")
    run("resume",live,0,"download",behavior="resume")
    assert (root/"pair.jpg").read_bytes()==payload and (root/"pair.jpg.mov").read_bytes()==video
    restart=live.copy()
    restart[3]="second.jpg"
    run("second-cut",restart,1,"download",behavior="cut")
    run("restart-video",restart,0,"download",behavior="restart-video")
    assert (root/"second.jpg").read_bytes()==payload and (root/"second.jpg.mov").read_bytes()==video
    assert not list(root.glob(".direct-*"))
    verified=["check-cleanup",zone,subject,record,"pair.jpg"]
    old=["check-retention",zone,subject,record,"pair.jpg","123456790"]
    assert run("complete",verified,0,"copy-verified",behavior="copy-ok")["paired"] is True
    assert run("aged",old,0,"copy-verified",behavior="copy-ok")["paired"] is True
    run("fresh",old[:-1]+["123456789"],1,"copy",behavior="copy-ok")
    run("no-date",old,1,"copy",behavior="copy-date")
    run("copy-trash",verified,1,"copy",behavior="copy-trash")
    run("changed",verified,1,"records/lookup",behavior="copy-stale")
    run("no-pair",verified[:-1]+["image.bin"],1,"copy",behavior="copy-ok")
    run("unowned",verified[:-1]+["other.jpg"],1,"copy",behavior="copy-ok")
    motion_file=root/"pair.jpg.mov"
    motion_file.write_bytes(video[::-1])
    run("edited",verified,1,"copy",behavior="copy-ok")
    assert motion_file.read_bytes()==video[::-1]
    motion_file.write_bytes(video)
    target=[zone,subject,record,"pair.jpg"]
    stage=["plan-retention",*target,"123456790"]
    for step,source in (("safe-cut","changes/zone"),("safe-duplicate","changes/zone"),("safe-stale","records/lookup"),("safe-corrupt","verify-original")):
        run(step,stage,1,source,behavior=step)
    proof=run("keep-plan",stage,0,"planned",behavior="safe-ok")["confirmation"]
    command=["apply-retention",*target,"123456790"]
    run("legacy-denied",["apply-retention",*target,"elapsed:2:0:0",proof],1,"approval",behavior="safe-ok")
    run("keep-denied",command+[rnd()],1,"approval",behavior="safe-ok")
    run("keep-switch",command+[proof],1,"validate",behavior="switch")
    assert not kept["trash"]
    run("keep-apply",command+[proof],0,"retained",behavior="safe-ok")
    assert kept==dict(trash=True,writes=1)
    document("retained")
    run("keep-repeat",command+[proof],1,"selection",behavior="safe-ok")
    move=["quarantine",*target]
    token_move=run("move-plan",["plan-cleanup",*target],0,"planned",behavior="safe-ok")["confirmation"]
    run("move-cut",move+[token_move],1,"changes/zone",behavior="safe-cut")
    run("move-shift",move+[token_move],1,"changes/zone",behavior="safe-shift")
    run("move-other-owner",move+[token_move],1,"changes/zone",behavior="safe-other-owner")
    run("move-switch",move+[token_move],1,"validate",behavior="switch")
    run("move-stale",move+[token_move],1,"records/lookup",behavior="safe-stale")
    run("move-denied",move+[proof],1,"approval",behavior="safe-ok")
    document("unchanged")
    run("move",move+[token_move],0,"quarantined",behavior="safe-ok")
    document("quarantined")
    still,=root.glob(".hold-*.still")
    # Recover the interrupted two-component transition in either direction.
    still.rename(root/"pair.jpg")
    document("partial")
    run("move-resume",move+[token_move],0,"quarantined",behavior="safe-ok")
    document("resumed")
    (root/"pair.jpg").write_bytes(video[::-1])
    restore_local=["restore-local",*target,token_move]
    run("move-conflict",restore_local,1,"local-copy",behavior="safe-ok")
    assert (root/"pair.jpg").read_bytes()==video[::-1]
    (root/"pair.jpg").unlink()
    run("move-restore",restore_local,0,"restored-local",behavior="safe-ok")
    document("restored")
    assert (root/"pair.jpg").read_bytes()==payload and motion_file.read_bytes()==video
    assert not list(root.glob(".hold-*"))
    run("upload-digest",["upload",zone,new,"new.jpg","0"*64],1,"source",behavior="upload")
    uploaded=run("mobile-probe-write",probe+["--upload","new.jpg",new,sha(jpeg),"--confirm-write"],0,"readback",behavior="probe-write")
    witness("mobile-probe-write",[master,asset,sha(photo)],[uploaded["master"],uploaded["asset"],uploaded["thumbnail"]["sha256"]])
    assert uploaded["thumbnail"]==dict(bytes=len(photo),sha256=sha(photo)) and uploaded["master"]==master and uploaded["asset"]==asset
    assert received==[sha(jpeg)] and len(committed)==2
    probe_received=received.copy()
    # User-selected private directory, no explicit job or expected hash argument.
    folder_path=root/"import"
    folder_path.mkdir(mode=0o700)
    (root/"new.jpg").rename(folder_path/"new.jpg")
    received,committed=[],{}
    bad_dir=["live-check","--write","import","--confirm-write"]
    (root/"alias").symlink_to("import")
    run("mobile-directory-link",["live-check","--write","alias","--confirm-write"],2,"directory")
    (root/"alias").unlink()
    (folder_path/"extra.jpg").write_bytes(jpeg)
    run("mobile-directory-extra",bad_dir,2,"directory")
    (folder_path/"extra.jpg").unlink()
    assert not received and not committed
    original_job=sha(("mobile-v1/new.jpg/"+sha(jpeg)).encode())
    new=f"{original_job[:8]}-{original_job[8:12]}-8{original_job[13:16]}-a{original_job[17:20]}-{original_job[20:32]}"
    master,asset=rnd(),rnd()
    for step_name,args in (("directory",["live-check","--write","import","--confirm-write"]),
                     ("repeat-directory",probe+["--upload","import","--confirm-write"])):
        reply=run("mobile-"+step_name,args,0,"readback",behavior="probe-write")
        assert reply["asset"]==asset and reply["master"]==master
        assert received==[sha(jpeg)] and len(committed)==2
    probe_received.extend(received)
    # First item is already linked. Lose the reply for the second item.
    earlier,still=committed,jpeg
    earlier[master]["fields"]["resOriginalRes"]["value"]["downloadURL"]="https://"+cdn+"/still?sig="+flow
    master,asset,committed,received=rnd(),rnd(),{},[]
    source_name="sample.mp4"
    pattern=Path("tests/pattern.mp4").read_bytes()
    assert sha(pattern)=="2b64848ce90e26ca043edff227d6668c82f9fd2a90df36ed0513109f371ce84d"
    jpeg=pattern+(40).to_bytes(4,"big")+b"free"+secrets.token_bytes(32)
    movie=sha(jpeg)
    (folder_path/source_name).write_bytes(jpeg)
    key_hash=sha(("mobile-v1/"+source_name+"/"+movie).encode())
    new=f"{key_hash[:8]}-{key_hash[8:12]}-8{key_hash[13:16]}-a{key_hash[17:20]}-{key_hash[20:32]}"
    directory=probe+["--upload","import","--confirm-write"]
    for phase,status,stage in (("lost",5,"commit"),("blocked",3,"commit-uncertain")):
        result=run("mobile-movie-"+phase,directory,status,stage,behavior="probe-batch")
        assert result["completed"]==1 and received==[movie] and len(committed)==2
    run("mobile-recover",["live-check","--recover-upload",new,master,asset,"--confirm-write"],0,"reconciled",behavior="reconcile")
    result=run("mobile-movie-repeat",directory,0,"readback",behavior="probe-batch")
    assert result["completed"]==2 and result["asset"]==asset and received==[movie] and len(committed)==2
    check_location=["live-check","--observe-location",new]
    committed[asset]["fields"]["assetDate"]=dict(value=1700000000000)
    committed[asset]["fields"]["masterRef"]=dict(value=dict(recordName=rnd()))
    run("mobile-location-conflict",check_location,1,"records/lookup",behavior="late-conflict")
    committed[asset]["fields"]["masterRef"]=dict(value=dict(recordName=master))
    start_location=time.monotonic()
    updated=run("mobile-location",check_location,0,"location-observed",behavior="late-video")
    assert updated["locationPolls"]==1 and updated["hasLocation"] and time.monotonic()-start_location>=10 and received==[movie]
    compat=["live-check","--write","import"]
    run("mobile-no-consent",compat,2,None)
    run("mobile-mismatch",["contract-check","--session",rnd(),"--upload","import","--confirm-write"],2,None)
    for phase,args in (("compat",compat),("compat-probe",directory[:-1])):
        result=run("mobile-"+phase,args,0,"readback","WRITE\n","probe-batch")
        assert result["completed"]==2 and result["asset"]==asset and received==[movie] and len(committed)==2
    probe_received.extend(received)
    (folder_path/source_name).unlink()
    source_name,jpeg="new.jpg",still
    (folder_path/"new.jpg").rename(root/"new.jpg")
    folder_path.rmdir()
    capture_ms=1700000000000+secrets.randbelow(1000000000)
    for lost in (False,True):
        new,received,committed,audit_jobs=str(uuid.uuid4()),[],{},set()
        master,asset,before_upload,after_upload=rnd(),rnd(),rnd(),rnd()
        audit_cmd=["live-check","--verify-write","new.jpg",new,sha(jpeg),"--confirm-write"]
        if lost:
            run("mobile-lost",audit_cmd,1,"commit",behavior="audit-lost")
            run("mobile-many",audit_cmd,1,"audit",behavior="audit-many")
            run("mobile-resolve",audit_cmd,0,"reconciled",behavior="audit-resolve")
            run("mobile-resolved",audit_cmd,1,"audit",behavior="audit-resolve")
            assert audit_jobs=={new} and received==[sha(jpeg)]
        else:
            for phase in ("verify","verified"):
                checked=run("mobile-"+phase,audit_cmd,0,"duplicate-verified",behavior="audit-check")
                witness("mobile-"+phase,[True,asset,master,len(jpeg),capture_ms,True],
                    [checked["duplicate"],checked["asset"],checked["master"],checked["bytes"],checked["captureTimeMs"],checked["hasLocation"]])
                assert len(audit_jobs)==2 and len(committed)==2 and received==[sha(jpeg)]*2
            committed[asset]["fields"]["assetDate"]["value"]+=1
            run("mobile-metadata-change",audit_cmd,1,"records/lookup",behavior="audit-check")
            committed[asset]["fields"]["assetDate"]["value"]=capture_ms
            assert len(audit_jobs)==2 and len(received)==2
            cleanup=["live-check","--observe-cleanup",new]
            run("mobile-wait",cleanup,1,"audit",behavior="audit-wait")
            run("mobile-false",cleanup,1,"records/lookup",behavior="audit-false")
            committed[asset]["fields"]["isDeleted"]["value"]=1
            run("mobile-cleanup",cleanup,0,"cleanup-observed",behavior="audit-clean")
        assert (root/"new.jpg").read_bytes()==jpeg
        probe_received.extend(received)
    new,received,committed=str(uuid.uuid4()),[],{}
    master,asset=rnd(),rnd()
    pending=["upload",zone,new,"new.jpg",sha(jpeg)]
    run("index-busy",pending,1,"indexing",behavior="index-busy")
    assert not received and not committed
    run("upload-pending",pending,1,"records/lookup",behavior="await-index")
    run("wrong-candidate",["recover-upload",zone,new,rnd(),asset],1,"commit-uncertain",behavior="await-index")
    run("index-corrupt",pending,1,"verify-original",behavior="bad-original")
    assert received==[sha(jpeg)] and len(committed)==2
    for step in ("upload","repeat-upload"):
        answer=run(step,["upload",zone,new,"new.jpg",sha(jpeg)],0,"readback",behavior="upload")
        assert answer["master"]==master and answer["asset"]==asset and answer["duplicate"] is False
    assert received == [sha(jpeg)] and len(committed)==2
    original=sha(jpeg)
    new,committed=str(uuid.uuid4()),{}
    request=["upload",zone,new,source_name,original]
    run("no-room",request,1,"quota",behavior="no-room")
    run("private-slot",request,1,"reserve",behavior="private-slot")
    run("quota-full",request,1,"reserve",behavior="quota-full")
    assert received==[original] and not committed
    assert run("duplicate",request,0,"readback",behavior="duplicate")["duplicate"] is True
    run("broken-link",request,1,"records/lookup",behavior="broken-link")
    run("relinked",request,0,"readback",behavior="duplicate")
    assert received==[original]*2
    new,committed=str(uuid.uuid4()),{}
    request=["upload",zone,new,source_name,original]
    run("lost-commit",request,1,"commit",behavior="lost-commit")
    run("uncertain",request,1,"commit-uncertain",behavior="lost-commit")
    assert len(committed)==2 and received==[original]*3
    recover=["recover-upload",zone,new,master,asset]
    run("bad-original",recover,1,"verify-original",behavior="bad-original")
    run("moved",recover,1,"records/lookup",behavior="moved")
    run("reconcile",recover,0,"reconciled",behavior="reconcile")
    run("already-linked",recover,1,"commit-uncertain",behavior="reconcile")
    run("after-recovery",request,0,"readback",behavior="reconcile")
    assert received==[original]*3
    livecheck=["verify-live",zone,master,asset,original,sha(video)]
    run("missing-motion",livecheck,1,"verify-original",behavior="reconcile")
    run("bad-motion",livecheck[:-1]+[sha(payload)],1,"verify-original",behavior="pair")
    assert run("verify-live",livecheck,0,"verified",behavior="pair")["paired"]
    (root/"new.mov").write_bytes(video)
    for behavior in ("dual-lost","dual-ok"):
        new,companion,master,asset=str(uuid.uuid4()),str(uuid.uuid4()),rnd(),rnd()
        slot_ids,slots,committed=[new,companion],{},{}
        duo=["upload-live",zone,new,"new.jpg",original,companion,"new.mov",sha(video)]
        if behavior=="dual-lost":
            run("dual-quota",duo,1,"quota",behavior="dual-quota")
            run("dual-lost",duo,1,"commit",behavior=behavior)
            run("dual-uncertain",duo,1,"commit-uncertain",behavior=behavior)
            recover=["recover-upload",zone,new,master,asset]
            run("dual-corrupt",recover,1,"verify-original",behavior="dual-corrupt")
            run("dual-recover",recover,0,"reconciled",behavior=behavior)
        else:
            run("dual-ok",duo,0,"readback",behavior=behavior)
        answer=run(behavior+"-repeat",duo,0,"readback",behavior=behavior)
        assert answer["paired"] and answer["master"]==master and answer["asset"]==asset
        assert list(slots.values())==[original,sha(video)] and len(committed)==2
    (root/"new.mov").unlink()
    first_upload=received.copy()
    new,received,committed=str(uuid.uuid4()),[],{}
    master,asset=rnd(),rnd()
    source_name="clip.mp4"
    jpeg=pattern+(17*1024*1024).to_bytes(4,"big")+b"free"+secrets.token_bytes(17*1024*1024-8)
    (root/source_name).write_bytes(jpeg)
    run("cancel-stream",["upload",zone,new,source_name,sha(jpeg)],-15,None,behavior="abort")
    mobile_write=["live-check","--write",source_name,new,sha(jpeg)]
    run("mobile-unconfirmed",mobile_write,2,None,behavior="interrupted-upload")
    for step in ("mobile-auto-upload","linked-upload"):
        args=mobile_write+["--confirm-write"] if step.startswith("mobile-") else ["upload",zone,new,source_name,sha(jpeg)]
        answer=run(step,args,0,"readback",behavior="interrupted-upload")
        assert answer["master"]==master and answer["asset"]==asset and answer["duplicate"] is False
    assert received==[sha(jpeg)] and len(committed)==2 and len(interrupted)==1
    clip=sha(jpeg)
    clip_prefix=sha(jpeg[:32768])
    (root/source_name).unlink()
    new,committed=str(uuid.uuid4()),{}
    master,asset=rnd(),rnd()
    source_name="large.mp4"
    with (root/source_name).open("xb") as file:
        big_head=b"\x00\x00\x00\x14ftypmp42"+secrets.token_bytes(64)
        big_tail=secrets.token_bytes(64)
        file.write(big_head)
        file.seek(big_size-64)
        file.write(big_tail)
    big_hash=file_sha(root/source_name)
    big=run("large",["upload",zone,new,source_name,big_hash],0,"readback",behavior="big")
    assert big["bytes"]==big_size and len(committed)==2 and len(streamed)==1
    (root/source_name).unlink()
    sync=["delta",zone]
    run("closed-output",sync,1,None)
    assert run("initial",sync,0,"delta")["changes"][record]["tag"]==tag
    run("cut-page",sync,1,"changes/zone",behavior="cut-page")
    run("alien",sync,1,"validate",behavior="switch")
    diff=run("restart",sync,0,"delta")["changes"]
    assert set(diff)=={removed,record} and diff[removed] is None
    assert run("idle",sync,0,"delta")["changes"]=={}
    assert run("reset",sync,0,"delta",behavior="reset")["reset"] is True
    listing=run("catalog",["catalog",zone],0,"catalog")
    witness("membership",{album:[subject,record]},listing["albums"])
    witness("crops",{person:sorted([face,extra]),pet:[pet_face]},listing["people"])
    witness("hierarchy",{folder:dict(folder=True,position=10,parent=None,tag=tag),
        album:dict(folder=False,position=0,parent=folder,tag=tag)},listing["collections"])
    assert listing["collections"][album]["parent"]==folder and listing["collections"][folder]["folder"]
    assert listing["persons"][person]=={"order":9} and person_label not in str(listing)
    assert listing["memories"][memory]["assets"]==[memory_asset] and listing["memories"][memory]["persons"]==[memory_person]
    named=run("labels",["catalog",zone,"--labels"],0,"catalog")
    witness("persons",{person:dict(order=9,name=person_label),pet:dict(order=17,name="Paws")},named["persons"])
    witness("memories",{memory:dict(assets=[memory_asset],persons=[memory_person],created=1234,favorite=True,
        rejected=False,userCreated=False,title="Lake",subtitle=None)},named["memories"])
    assert named["collections"][album]["title"]=="Blue"
    result=run("album-feed",["catalog-changes",zone],0,"catalog-changes",behavior="catalog-changes")
    witness("invalidated",[face],result["changed"])
    result=run("album-expired",["catalog-changes",zone],0,"catalog",behavior="album-expired")
    assert result["reset"] is True
    witness("reset",listing["albums"],result["albums"])
    run("orphan",["catalog",zone],1,"changes/zone",behavior="orphan")
    smart=["smart",zone,"FAVORITE"]
    for kind in ("FAVORITE","ALL","HIDDEN","DELETED","BURST","VIDEO","LIVE","PANORAMA","SCREENSHOT","SLOMO","TIMELAPSE"):
        result=run("smart-"+kind,["smart",zone,kind],0,"smart",behavior="smart-"+kind)
        witness("smart-"+kind,[record,subject],result["items"])
    run("rank-loop",smart,1,"records/query",behavior="rank-loop")
    crop=["face-file",zone,person,face,sha(payload),"cover.bin"]
    run("foreign-face",crop[:2]+[extra]+crop[3:],1,"records/lookup",behavior="face-ok")
    for flag in ("face-private","face-expired","face-denied-body"):
        run(flag,crop,1,"face",behavior=flag)
        assert not (root/"cover.bin").exists()
    run("cover",crop,0,"face",behavior="face-ok")
    witness("cover",sha(payload),file_sha(root/"cover.bin"))
    (root/"cover.bin").unlink()
    run("cycle",["catalog",zone],1,"changes/zone",behavior="cycle")
    run("wrong-tag",["rename-album",zone,album,rnd()],1,"records/lookup",label+"\n","album")
    for step in ("rename","repeat-rename"):
        run(step,["rename-album",zone,album,tag],0,"rename",label+"\n","album")
    assert album_state["name"]==label
    run("conflict",["favorite",zone,record,tag],1,"records/modify",behavior="conflict")
    assert not favorite
    assert run("favorite",["favorite",zone,record,tag],0,"delta")["changes"][record]["favorite"] is True
    assert favorite
    run("stale",["favorite",zone,record,tag],1,"records/lookup")
    plan=run("plan",["plan-restore",zone,trash],0,"plan")
    request=["restore-asset",zone,trash]
    run("bad-proof",request+[rnd()],1,"records/lookup")
    assert not restored
    check=request+[plan["confirmation"]]
    for behavior in ("restore-conflict","wrong-zone","ambiguous"):
        run(behavior,check,1,"records/lookup" if behavior=="ambiguous" else "records/modify",behavior=behavior)
        assert not restored
    assert run("recover",check,0,"delta")["changes"][trash]["trash"] is False
    assert restored
    run("again",check,1,"records/lookup")
    assert run("confirmed",sync,0,"delta")["changes"]=={}
    gap_plan=run("gap-plan",["plan-restore",zone,gap],0,"plan")
    gap_args=["restore-asset",zone,gap,gap_plan["confirmation"]]
    run("gap-apply",gap_args,1,"write-uncertain",behavior="gap")
    run("gap-retry",gap_args,1,"write-uncertain")
    def check_trash_links(confirm,valid):
        def digest(parts):
            return sha(json.dumps(parts,sort_keys=True,separators=(",",":")).encode())
        binding=sha(f"{sha(ca.read_bytes())}-{server.server_port}:{profile}".encode())
        library=digest([binding,owner,cloud,scope])
        identity=["trash",library,subject,versions[revision()]]
        assert confirm["confirmation"]==digest([*identity,record])
        run("ref-legacy",[*valid[:-1],digest(identity)],1,"records/lookup",behavior="flag")
        assert master!=record
        for kind in ("missing","changed"):
            before=(revision(),list(writes),dict(flags),len(events))
            plan=run("ref-plan-"+kind,["plan-trash",zone,subject],int(kind=="missing"),
                     "records/lookup" if kind=="missing" else "plan",behavior="ref-"+kind)
            if kind=="missing":
                assert "confirmation" not in plan
            denied=run("ref-apply-"+kind,valid,1,"records/lookup",behavior="ref-"+kind)
            assert "confirmation" not in denied
            if kind=="changed":
                assert plan["confirmation"]==digest([*identity,master])!=confirm["confirmation"]
            assert (revision(),writes,flags)==before[:3]
            assert not any(e[3].endswith("/modify") for e in events[before[3]:])
            # Separate subject, matching ACK and changed or absent reference only on readback.
            item,original,replacement=ref_subjects[kind]
            assert len({item,original,replacement,subject,record})==5
            mode_name="ref-after-"+kind
            planned=run(mode_name+"-plan",["plan-trash",zone,item],0,"plan",behavior=mode_name)
            apply=["trash-asset",zone,item,planned["confirmation"]]
            uncertain=run(mode_name+"-apply",apply,1,"pending-review",behavior=mode_name)
            assert type(uncertain["unconfirmed"]) is int and uncertain["unconfirmed"]==1 and "changes" not in uncertain
            run(mode_name+"-retry",apply,1,"write-uncertain",behavior=mode_name)
            if kind=="changed":
                assert ref_alias not in (item,subject)
                for suffix,target,behavior in (("subject",item,mode_name),("alias",ref_alias,"ref-alias")):
                    blocked=run("ref-replan-"+suffix,["plan-trash",zone,target],1,"pending-review",behavior=behavior)
                    assert type(blocked["unconfirmed"]) is int and blocked["unconfirmed"]==1 and "confirmation" not in blocked
            assert kind in ref_applied and len(writes)==len(before[1])+1
            assert sum(e[3].endswith("/modify") for e in events[before[3]:])==1
            assert (revision(),flags)==(before[0],before[2])
        # Both unresolved objects must leave the untouched approval usable.
        assert ref_applied=={"missing","changed"}

    for action in ("hide","unhide","trash"):
        confirm=run("plan-"+action,["plan-"+action,zone,subject],0,"plan",behavior="flag")
        call=[action+"-asset",zone,subject]
        run(action+"-wrong",call+[gap_plan["confirmation"]],1,"records/lookup",behavior="flag")
        valid=call+[confirm["confirmation"]]
        if action=="trash":
            check_trash_links(confirm,valid)
        change=run(action,valid,0,"delta",behavior="flag")["changes"][subject]
        assert change["trash"] is (action=="trash") and change["hidden"] is (action=="hide")
        run(action+"-stale",valid,1,"records/lookup",behavior="flag")
    assert revision()==3
    def initial_trash():
        # Inspect only the denial and cursor fields of this disposable fixture.
        def protected():
            assert os.environ["FERRYLIGHT_TEST_VAULT"]=="disposable" and not android
            saved=subprocess.run(["secret-tool","lookup","application","ferrylight-direct",
                "scope",sha(ca.read_bytes())+"-"+str(server.server_port),"profile",profile],
                capture_output=True,timeout=10)
            assert saved.returncode==0 and not saved.stderr
            state=json.loads(saved.stdout)
            assert state["owner"]==owner
            return {k:state.get(k) for k in ("trashPending","retentionPending","unverified","cursors")}
        for success in ("same","duplicate","absent"):
            initial_state.clear()
            initial_state.update(zone=dict(scope,zoneName=rnd()),read=False,applied=False,start=rnd(),end=rnd())
            # Tokens are legitimate HTTP inputs. Guard only output and reports.
            for field in ("start","end"):
                raw=initial_state[field].encode()
                cursor_markers.update((raw,raw.hex().encode(),base64.b64encode(raw)))
            library=initial_state["zone"]["zoneName"]
            name="initial-trash-"+success
            plan=["plan-trash",library,subject]
            proof=run(name+"-plan",plan,0,"plan",behavior=name)["confirmation"]
            cmd=["trash-asset",library,subject,proof]
            if success=="same":
                for conflict in ("missing","changed","first","last","lookup-missing","lookup-changed"):
                    initial_state["read"]=False
                    trial="initial-trash-"+conflict
                    before=protected()
                    offset=len(events)
                    stage="records/lookup" if conflict.startswith("lookup-") else "changes/zone"
                    reply=run(trial,cmd,1,stage,behavior=trial)
                    assert not {"changes","reset","confirmation"} & reply.keys()
                    assert initial_state["read"] and not initial_state["applied"] and protected()==before
                    assert not any(r[0]==case for r in modify_log)
                    assert not any(e[3].endswith("/modify") for e in events[offset:])
                assert run(name+"-replan",plan,0,"plan",behavior=name)["confirmation"]==proof
            initial_state["read"]=False
            offset=len(events)
            reply=run(name,cmd,0,"delta",behavior=name)
            assert reply["changes"]=={subject:dict(tag=tag+"x",favorite=False,hidden=False,trash=True)}
            assert reply["reset"] is False and initial_state["applied"]
            assert [r for r in modify_log if r[0]==case]==[[case,1,1,1]]
            assert sum(e[3].endswith("/modify") for e in events[offset:])==1
            reopened=run(name+"-reopen",["delta",library],0,"delta",behavior="initial-trash-reopen")
            assert reopened["changes"]=={} and reopened["reset"] is False
    initial_trash()
    run("logout",["logout"],0,"logout")
    assert cookie is None and token is None
    run("removed",["restore"],1,"vault")
    run("sms",["login","--sms","2"],0,"login",login,"sms",True)
    run("uncertain",["logout"],1,"revocation-uncertain",behavior="timeout")
    run("local-clear",["restore"],1,"vault")
    run("trusted",["login"],0,"login",credentials,"trusted")
    run("revoke",["logout"],0,"logout")
    run("noop-start",["login"],0,"login",credentials,"trusted")
    run("noop",["logout"],1,"revocation-uncertain",behavior="no-op")
    assert cookie and token
    run("noop-cleared",["restore"],1,"vault")
    for response in ("lying","explicit-no","empty-204"):
        run("session-"+response,["login"],0,"login",credentials,"trusted")
        run(response,["logout"],1,"revocation-uncertain",behavior=response)
        assert cookie and token
        run("cleared-"+response,["restore"],1,"vault")
    run("local-start",["login"],0,"login",credentials,"trusted")
    run("local-only",["local-logout"],0,"local-logout")
    assert cookie and token
    run("local-missing",["restore"],1,"vault")
    run("second",["login"],0,"login",credentials,"trusted")
    previous = cookie
    run("lost-store",["renew"],1,"save",behavior="lost-store")
    assert previous != cookie
    run("invalidated",["restore"],1,"validate",behavior="invalidated")
    run("stale-logout",["logout"],1,"revocation-uncertain",behavior="invalidated")
    run("stale-clear",["restore"],1,"vault")
    for protocol in ("s2k","s2k_fo"):
        for count in (12000,17001):
            for ascii_only in (True,False):
                password=rnd()+("" if ascii_only else "-雪-ø")
                run("interop",["login"],0,"login",user+"\n"+password+"\n","vector")
                run("forget",["logout"],0,"logout")
    from mobile_installed import probe as mobile_probe
    def begin(model,state):
        global mobile_model,mobile_state,mode,case,first_event
        mobile_model,mobile_state,mode,case,first_event=model,state,"trusted",rnd(),len(events)
    def observe():
        assert not errors
        assert all(type(r[4]) is int for r in events[first_event:])
        return [r[1:] for r in events[first_event:]]
    prior=len(events)
    prior_modify=len(modify_log)
    check_controls()
    common_cases=mobile_probe(exe,ca,server.server_port,user,password,begin,observe,mobile_output)
    assert not errors
    # The independent paired run is persisted separately from the randomized suite.
    events=events[:prior]
    server.shutdown()
    if "FL_DIRECT" in os.environ:
        report = dict(revision=os.environ["EXPECTED_SHA"],run=os.environ["GITHUB_RUN_ID"],
            attempt=os.environ["GITHUB_RUN_ATTEMPT"], archive=sha(Path(os.environ["FL_ARCHIVE"]).read_bytes()),
            audit=audit_events,registrations=registrations,readbacks=readbacks,indexChecks=index_checks,program=sha(exe.read_bytes()),launcher=sha(launcher.read_bytes()),notices=notices,mail_times=mail_times,local=local,prompts=prompts,streams=streams,commands=commands,controls=controls,interval=interval,contracts=contracts,options=options,profiles=profile_runs, cases=cases, initialTrash=initial_traces, modifyLog=modify_log[:prior_modify], server=events, files=files, source=sha(payload), uploaded=probe_received+first_upload+received, original=original, movie=movie, clip=clip,clipPrefix=clip_prefix,interrupted=interrupted,
            safety=safety,paired=live_events,collections=collections,edits=edits,streamed=streamed,big=big_hash,outcomes=outcomes,vectors=vectors,writes=writes,ranges=ranges,motion=sha(video),edited=sha(video[::-1]),prefix=sha(video[:65536]),cursors=observed,chain=[sha(x.encode()) for x in tokens])
        encoded=json.dumps(report)
        check_cursors(encoded.encode())
        paired={k: report[k] for k in ("revision","run","attempt","archive","program")}
        paired["cases"]=common_cases
        mobile_json=json.dumps(paired)
        check_cursors(mobile_json.encode())
        Path(os.environ["FL_DIRECT"]).write_text(encoded)
        Path(os.environ["FL_DIRECT"]).with_name("mobile-installed.json").write_text(mobile_json)
print("PASS installed direct SRP, device and SMS challenges, session rotation, download and conditional favorite")
