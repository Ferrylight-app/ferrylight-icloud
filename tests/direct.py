"""Fresh HTTPS peer and disposable Secret Service for the installed direct client."""
import base64
import hashlib
import shutil
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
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

payload = secrets.token_bytes(137957)
events, cases, files, errors = [], [], [], []
auth = "idmsa.apple.com"
setup = "setup.icloud.com"
cloud = "p99-ckdatabasews.icloud.com"
cdn = "p99-icloud.icloud-content.com"
token, cookie, trust, flow = rnd(), rnd(), rnd(), rnd()
used = secrets.randbelow(10000)


class Peer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, value=None, **headers):
        raw = value if isinstance(value, bytes) else json.dumps(value or {}).encode()
        events.append([case, self.command, self.headers["Host"], self.path.split("?")[0], status])
        self.send_response(status)
        for key, val in headers.items():
            self.send_header(key, val)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError,ConnectionResetError,ssl.SSLEOFError):
            if mode != "bad-range":
                raise

    def serve(self):
        global token, cookie, trust, flow, verifier, trusted, favorite, restored
        host = self.headers["Host"]
        path = self.path.split("?")[0]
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
        if host == auth:
            assert path.startswith("/appleauth/auth/") and not self.headers.get("Cookie")
            assert self.headers["X-Apple-Frame-Id"] == self.headers["X-Apple-OAuth-State"]
            if path.endswith("/signin/init"):
                if mode == "rate":
                    return self.send(429)
                if mode == "redirect":
                    return self.send(307, Location="https://127.0.0.1/forbidden")
                assert data["accountName"] == user and data["protocols"] == ["s2k","s2k_fo"]
                flow, token, trust, trusted = rnd(), rnd(), rnd(), False
                salt = secrets.token_bytes(16)
                digest = hashlib.sha256(password.encode())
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
                assert data["c"] == flow and data["accountName"] == user and not data["trustTokens"]
                if verifier.verify_session(base64.b64decode(data["m1"])) != base64.b64decode(data["m2"]):
                    return self.send(401)
                trusted = mode in ("trusted","vector")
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
            if self.command=="POST":
                assert self.path=="/upload?sig="+flow and body==jpeg
                received.append(sha(body))
                return self.send(200, {"singleFile":dict(size=len(body),receipt=flow,fileChecksum=received[-1])})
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
            return self.send(200, payload)
        good = cookie and self.headers.get("Cookie") == "X-APPLE-WEBAUTH-TOKEN="+cookie
        if host==photos:
            assert good and self.path.endswith("?dsid="+owner) and data["zoneName"]=="PrimarySync"
            if path.endswith("/createUploadUrl"):
                assert data["assets"]=={new:len(jpeg)}
                if mode=="quota-full":
                    return self.send(403)
                return self.send(200,{"uploadUrls":{new:"https://"+cdn+"/upload?sig="+flow}})
            assert path.endswith("/putAsset") and data["importGroup"]==new and not committed
            file, = data["files"]
            assert file["fileName"]==source_name and file["singleFileUploadRequest"]["receipt"]==flow
            committed.update({master:entry(master,"CPLMaster",resOriginalRes={"size":len(jpeg)}),
                              asset:entry(asset,"CPLAsset",masterRef={"recordName":master})})
            if mode=="lost-commit":
                self.close_connection=True
                events.append([case,"POST",host,path,None])
                return
            status=409 if mode=="duplicate" else 200
            return self.send(status,[dict(cplMaster=master,cplAsset=asset,response={"status":status})])
        if host == cloud:
            assert good and self.path.endswith("?dsid="+owner)
            if "/shared/" in path:
                assert data["zoneID"]==dict(zoneName=shared[0],ownerRecordName=shared[1],zoneType="REGULAR_CUSTOM_ZONE")
                assert data["records"]==[dict(recordName="cloudkit.zoneshare")]
                participants=[dict(userIdentity=dict(userRecordName=k)) for k in (rnd(),rnd())]
                return self.send(200,dict(records=[dict(zoneID=data["zoneID"],recordName="cloudkit.zoneshare",
                                                        participants=participants if mode!="no-identity" else [])]))
            if path.endswith("/changes/zone"):
                req,=data["zones"]
                assert req["zoneID"]==scope and req["reverse"] is False
                cursor=req.get("syncToken")
                if "CPLPerson" in req["desiredRecordTypes"]:
                    assert "position" in req["desiredKeys"]
                    if mode=="cycle":
                        rows=[entry(merged,"CPLPerson",mergeTargetRef=dict(recordName=merged)),
                              entry(face,"CPLFaceCrop",personRef=dict(recordName=merged))]
                    elif cursor==next_page:
                        rows=[entry(merged,"CPLPerson",mergeTargetRef=dict(recordName=person)),
                              entry(extra,"CPLFaceCrop",personRef=dict(recordName=merged)),
                              dict(recordName=retired,deleted=True),
                              entry(rnd(),"CPLContainerRelation",containerId=album,itemId=subject,position=-2),
                              entry(rnd(),"CPLContainerRelation",containerId=album,itemId=record,position=10)]
                    else:
                        assert cursor is None
                        rows=[entry(retired,"CPLFaceCrop",personRef=dict(recordName=person)),
                          entry(album,"CPLAlbum",albumType=0),
                          entry(rnd(),"CPLContainerRelation",containerId=album,itemId=record),
                          entry(person,"CPLPerson",isDeleted=0),
                          entry(face,"CPLFaceCrop",personRef={"recordName":person})]
                        return self.send(200,{"zones":[dict(zoneID=scope,records=rows,syncToken=next_page,moreComing=True)]})
                    return self.send(200,{"zones":[dict(zoneID=scope,records=rows,syncToken=rnd(),moreComing=False)]})
                assert req["desiredRecordTypes"]==["CPLAsset"]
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
                else:
                    assert data["records"]==[{"recordName":album}]
                row=entry(album,"CPLAlbum",albumType=0,albumNameEnc=base64.b64encode(album_state["name"].encode()).decode())
                row["recordChangeTag"]=album_state["tag"]
                return self.send(200,dict(records=[row]))
            if mode in ("upload","interrupted-upload","duplicate","broken-link"):
                assert path.endswith("/lookup") and [r["recordName"] for r in data["records"]]==[master,asset]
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
                    return self.send(200,dict(records=[dict(recordName=gap,recordType="CPLAsset",recordChangeTag=tag+"x",fields={})]))
                if name==subject:
                    k,n=[("isHidden",1),("isHidden",0),("isDeleted",1)][revision()]
                    assert mode=="flag" and change["fields"]=={k:{"value":n}}
                    flags[k]=n
                    flag_cases.add(case)
                    writes.append([case,"CPLAsset",k,n])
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
                    restored=True
                else:
                    assert name==record and change["fields"]=={"isFavorite":{"value":1}} and not favorite
                    if mode=="conflict":
                        return self.send(409)
                    writes.append([case,"CPLAsset","isFavorite",1])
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
                row=entry(subject,"CPLAsset",isExpunged=0,**flags)
                row["recordChangeTag"]=versions[revision()]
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
        assert host == setup and path.startswith("/setup/ws/1/")
        headers = {}
        if path.endswith("/accountLogin"):
            assert data["dsWebAuthToken"] == token and data["extended_login"] is True
            if trusted:
                assert data["trustToken"] == ("" if mode in ("trusted","lost-store","vector") else trust)
                if mode == "timeout":
                    return self.send(503)
                token, cookie = rnd(), rnd()
                if mode == "lost-store":
                    # Remove only this child's alias after the real lookup and peer rotation.
                    alias.unlink()
                headers = {"Set-Cookie":"X-APPLE-WEBAUTH-TOKEN="+cookie+"; Domain=.icloud.com; Path=/; Secure; HttpOnly",
                           "X-Apple-Session-Token":token}
        else:
            if path.endswith("/validate") and cookie is None:
                assert self.headers["Cookie"]=="X-APPLE-WEBAUTH-TOKEN="+revoked[0]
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
                if mode=="invalid-quota":
                    return self.send(200,{"storageUsageInfo":{"usedStorageInBytes":used},"familyStorageUsageInfo":{"familyMembers":[{"fullName":user,"usageInBytes":used}]}})
                return self.send(200, {"storageUsageInfo":{"totalStorageInBytes":10000,"usedStorageInBytes":used},"familyStorageUsageInfo":{"familyMembers":[{"fullName":user,"usageInBytes":used}]}})
            assert path.endswith("/validate")
        switch=android and path.endswith("/validate") and sum(e[3].endswith("/validate") for e in events)==2
        return self.send(200, dict(dsInfo={"dsid":other if mode == "switch" or switch else owner,"hsaVersion":2},
            hsaChallengeRequired=not trusted,hsaTrustedBrowser=trusted,isADPEnabled=mode=="adp",
            webservices={"photosupload":{"url":"https://"+photos},"ckdatabasews":{"url":"https://"+cloud}}), **headers)

    def do_GET(self):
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
                    "-addext","basicConstraints=critical,CA:FALSE","-addext","subjectAltName=IP:127.0.0.1","-keyout",key,"-out",ca], check=True, capture_output=True)
    server = HTTPServer(("127.0.0.1",0),Peer)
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
    if android:
        import time
        case,mode=rnd(),"android"
        out=Path(sys.argv[2])
        (out/"local.json").write_text(json.dumps(dict(profile=profile,user=user,password=password,code=code,
            record=record,removed=removed,tag=tag,used=used,master=master,digest=sha(payload))))
        (out.parent/"peer.pem").write_bytes(ca.read_bytes())
        (out.parent/"port").write_text(str(server.server_port))
        for _ in range(1200):
            if (out.parent/"done").exists():
                break
            time.sleep(1)
        server.shutdown()
        assert not errors and token and cookie and trusted
        start=["init","complete","accountLogin"]
        assert [e[3].split("/")[-1] for e in events]==start+start+["securitycode","trust"]+start+[
            "securitycode","trust","accountLogin","validate","zone","lookup","validate","zone","lookup",
            "validate","validate","validate","storageUsageInfo","validate","zone","zone","lookup",
            "validate","lookup","media","validate","lookup","media","validate","lookup","modify","zone","lookup",
            "validate","lookup"]
        assert favorite and writes==[[case,"CPLAsset","isFavorite",1]]
        assert [e[-1] for e in events if e[3].endswith("/trust")]==[403,200]
        assert [x[1] for x in observed]==[None,None,sha(tokens[0].encode()),sha(tokens[1].encode()),sha(tokens[2].encode())]
        sys.exit(0)
    fixture = subprocess.run([exe,"--mobile","fixtures","sample"],cwd=root,capture_output=True,check=True)
    photo = (root/"sample"/fixture.stdout.decode().strip()).read_bytes()
    shutil.rmtree(root/"sample")
    jpeg = photo[:2]+b"\xff\xfe\x00\x22"+rnd().encode()+photo[2:]
    (root/"new.jpg").write_bytes(jpeg)
    credentials = user+"\n"+password+"\n"
    login = credentials+code+"\n"

    def run(name, args, expected, stage, stdin="", behavior="", accepted=False, account=profile):
        global case, mode
        case, mode = rnd(), behavior
        env = os.environ.copy()
        env["PATH"]="/nonexistent"
        if mode == "disconnected":
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path="+str(root/"absent")
        elif mode == "lost-store":
            alias.symlink_to(bus.split(",",1)[0].split("=",1)[1])
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path="+str(alias)
        if name=="closed-output":
            r,w=os.pipe()
            os.close(r)
            with os.fdopen(w,"wb") as stream:
                p=subprocess.run([exe,"direct","--local-ca",ca,"--port",str(server.server_port),account,*args],
                    env=env,cwd=root,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.PIPE,timeout=20)
            assert not errors and not p.stderr and p.returncode==1
            cases.append([case,name,p.returncode,None,None,None])
            files.append([case, sorted(sha(x.read_bytes()) for x in root.iterdir() if x not in (ca,key))])
            return
        p = subprocess.run([exe,"direct","--local-ca",ca,"--port",str(server.server_port),account,*args],
                           env=env,
                           cwd=root, input=stdin.encode(), capture_output=True, timeout=20)
        assert not errors and not p.stderr and all(s.encode() not in p.stdout for s in (user,password,code,flow,trust,label,*tokens,token or "-",cookie or "-") if s != "-"), name
        confidential(p.stdout+p.stderr)
        reply = json.loads(p.stdout)
        if "localCleared" in reply:
            outcomes.append([case,reply["localCleared"],reply["remote"]])
        if args[0]=="login" and not expected:
            stored=subprocess.run(["secret-tool","lookup","application","ferrylight-direct",
                "scope",sha(ca.read_bytes())+"-"+str(server.server_port),"profile",account],
                capture_output=True,check=True,timeout=10)
            confidential(stored.stdout+stored.stderr)
            assert json.loads(stored.stdout)["owner"]==owner and json.dumps(code).encode() not in stored.stdout
        assert (p.returncode,reply["stage"],reply["codeAccepted"],reply["ok"]) == (expected,stage,accepted,not expected), (name,p.returncode,reply["stage"])
        assert reply["authenticated"] == (not expected and stage not in ("logout","local-logout") or stage in ("copy","reserve","commit","commit-uncertain","write-uncertain","source","download","records/lookup","quota","participants","changes/zone","records/modify") and bool(expected))
        cases.append([case,name,p.returncode,reply["stage"],reply["codeAccepted"],reply["authenticated"]])
        files.append([case, sorted(sha(x.read_bytes()) for x in root.iterdir() if x not in (ca,key))])
        return reply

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
    run("upload-digest",["upload",zone,new,"new.jpg","0"*64],1,"source",behavior="upload")
    for step in ("upload","repeat-upload"):
        answer=run(step,["upload",zone,new,"new.jpg",sha(jpeg)],0,"readback",behavior="upload")
        assert answer["master"]==master and answer["asset"]==asset
    assert received == [sha(jpeg)] and len(committed)==2
    original=sha(jpeg)
    new,committed=str(uuid.uuid4()),{}
    request=["upload",zone,new,source_name,original]
    run("quota-full",request,1,"reserve",behavior="quota-full")
    assert received==[original] and not committed
    run("duplicate",request,0,"readback",behavior="duplicate")
    run("broken-link",request,1,"records/lookup",behavior="broken-link")
    run("relinked",request,0,"readback",behavior="duplicate")
    assert received==[original]*2
    new,committed=str(uuid.uuid4()),{}
    request=["upload",zone,new,source_name,original]
    run("lost-commit",request,1,"commit",behavior="lost-commit")
    run("uncertain",request,1,"commit-uncertain",behavior="lost-commit")
    assert len(committed)==2 and received==[original]*3
    first_upload=received.copy()
    new,received,committed=str(uuid.uuid4()),[],{}
    master,asset=rnd(),rnd()
    source_name="clip.mp4"
    jpeg=b"\x00\x00\x00\x14ftypmp42"+secrets.token_bytes(17*1024*1024)
    (root/source_name).write_bytes(jpeg)
    for step in ("auto-upload","linked-upload"):
        answer=run(step,["upload",zone,new,source_name,sha(jpeg)],0,"readback",behavior="interrupted-upload")
        assert answer["master"]==master and answer["asset"]==asset
    assert received==[sha(jpeg)] and len(committed)==2 and len(interrupted)==1
    clip=sha(jpeg)
    clip_prefix=sha(jpeg[:32768])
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
    assert listing["albums"]=={album:[subject,record]} and listing["people"]=={person:sorted([face,extra])}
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
    for action in ("hide","unhide","trash"):
        confirm=run("plan-"+action,["plan-"+action,zone,subject],0,"plan",behavior="flag")
        call=[action+"-asset",zone,subject]
        run(action+"-wrong",call+[gap_plan["confirmation"]],1,"records/lookup",behavior="flag")
        valid=call+[confirm["confirmation"]]
        change=run(action,valid,0,"delta",behavior="flag")["changes"][subject]
        assert change["trash"] is (action=="trash") and change["hidden"] is (action=="hide")
        run(action+"-stale",valid,1,"records/lookup",behavior="flag")
    assert revision()==3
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
    server.shutdown()
    if "FL_DIRECT" in os.environ:
        report = dict(revision=os.environ["EXPECTED_SHA"],run=os.environ["GITHUB_RUN_ID"],
            attempt=os.environ["GITHUB_RUN_ATTEMPT"], archive=sha(Path(os.environ["FL_ARCHIVE"]).read_bytes()),
            program=sha(exe.read_bytes()), cases=cases, server=events, files=files, source=sha(payload), uploaded=first_upload+received, original=original, clip=clip,clipPrefix=clip_prefix,interrupted=interrupted,
            outcomes=outcomes,vectors=vectors,writes=writes,ranges=ranges,motion=sha(video),edited=sha(video[::-1]),prefix=sha(video[:65536]),cursors=observed,chain=[sha(x.encode()) for x in tokens])
        Path(os.environ["FL_DIRECT"]).write_text(json.dumps(report))
print("PASS installed direct SRP, device and SMS challenges, session rotation, download and conditional favorite")
