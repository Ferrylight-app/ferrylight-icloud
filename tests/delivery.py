"""Network boundary only. Execute the installed gateway CLI in a clean working directory."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import pty
import select
import ssl
import subprocess
import sys
import tempfile
import threading
import time

if not __debug__ or os.getenv("FERRYLIGHT_TEST_VAULT") != "disposable":
    sys.exit("Requires disposable Secret Service")
exe = Path(sys.argv[1]).resolve()
owner = "p" + secrets.token_hex(7)
password = secrets.token_hex(19)
code = str(secrets.randbelow(900000) + 100000)
token = secrets.token_hex(23)
rotation = secrets.token_hex(23)
person = secrets.token_hex(10)
challenge = secrets.token_hex(16)
zone = "PrimarySync"
asset, album = secrets.token_hex(8), secrets.token_hex(8)
content = secrets.token_bytes(137441)
title = "Travel " + secrets.token_hex(3)
state = dict(bearer=token,valid=False, name=None, members=[], uploaded=False, rev=1, mode="", issued=False, favorite=False)
buffer = bytearray()
offsets = []
started = threading.Event()
requests = []
results = []
gets = []

class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, http_status=200, **kw):
        raw = json.dumps(dict(owner=owner, **kw)).encode()
        self.send_response(http_status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def authorized(self):
        return state["valid"] and self.headers.get("Authorization") == "Bearer " + state["bearer"]

    def do_GET(self):
        gets.append(self.path.partition("?")[0])
        if not self.authorized():
            return self.send(401)
        if self.path == "/account":
            if state["mode"] == "malformed":
                return self.send(status=200,capacity=100,used=30,participants=[person,person])
            if state["mode"] == "leak":
                return self.send(status=200,capacity=100,used=30,participants=[state["bearer"]])
            return self.send(status=200,capacity=100,used=30,participants=[person])
        if self.path == "/libraries":
            return self.send(libraries=[dict(zone=zone, indexed=True)])
        if self.path.startswith("/pages?zone=" + zone):
            rows = [dict(id=asset, kind="image", asset=dict(isFavorite=dict(value=int(state["favorite"]))), master={})] if state["uploaded"] else []
            if rows:
                rows[0]["groups"] = [dict(kind="person",id=person)]
                rows.append(dict(id="hidden",kind="image",asset=dict(isHidden=dict(value=1)),master={},
                                 groups=[dict(kind="person",id=person)]))
            albums = [] if not state["name"] else [dict(id=album, name=state["name"], kind="album", members=state["members"])]
            base = self.path.partition("&base=")[2] or None
            if base:
                assert base == str(state["rev"] - 1)
            return self.send(zone=zone, base=base, status=200, changes=rows, albums=albums, token=str(state["rev"]))
        return self.send(404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        requests.append(self.path)
        if body["owner"] != owner:
            return self.send(403)
        if self.path == "/session/start":
            assert not self.headers.get("Authorization") and not self.headers.get("Cookie")
            if body["password"] != password:
                return self.send(403, message=password)
            if state["mode"] == "redirect":
                self.send_response(307)
                self.send_header("Location","/do-not-follow")
                self.end_headers()
                return
            state["issued"] = True
            return self.send(challenge=challenge)
        if self.path == "/session/verify":
            assert not self.headers.get("Authorization") and state["issued"]
            state["issued"] = False
            if body["challenge"] != challenge or body["code"] != code:
                return self.send(403, message=code)
            state["valid"] = True
            if state["mode"] == "wrong-owner":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(dict(owner="other",token=token,expires=int(time.time())+300)).encode())
                return
            return self.send(token=token, expires=int(time.time()) + (-1 if state["mode"] == "expired" else 300))
        if not self.authorized():
            return self.send(401)
        if self.path == "/session/renew":
            if state["mode"] == "deny":
                return self.send(403)
            state["bearer"] = rotation
            return self.send(token=rotation, expires=int(time.time())+600)
        if self.path == "/session/logout":
            state["valid"] = False
            return self.send(revoked=True)
        if state["mode"] == "deny":
            return self.send(403, message=token)
        if state["mode"] == "delay":
            started.set()
            time.sleep(2)
            return
        if self.path.startswith("/uploads/"):
            m = body["manifest"]
            assert m == dict(account=owner, zone=zone, parts=[[len(content), list(hashlib.sha256(content).digest())]])
            if self.path == "/uploads/reserve":
                if state["uploaded"]:
                    return self.send(complete=m)
                return self.send(offsets=[len(buffer)])
            if self.path == "/uploads/append":
                if state["mode"] == "interrupt" and len(buffer):
                    return self.send(503)
                assert body["offset"] == len(buffer) and body["part"] == 0
                offsets.append(len(buffer))
                buffer.extend(base64.b64decode(body["data"], validate=True))
                return self.send(offset=len(buffer))
            if self.path == "/uploads/commit":
                assert buffer == content
                state.update(uploaded=True, rev=state["rev"]+1)
                return self.send(503)
            if self.path == "/uploads/lookup":
                assert state["uploaded"]
                return self.send(complete=m)
        if self.path == "/assets/modify":
            assert body["asset"] == asset and body["base"] == str(state["rev"])
            state.update(favorite=body["favorite"], rev=state["rev"]+1)
            return self.send(zone=zone,token=str(state["rev"]))
        if self.path == "/albums/modify":
            if body["zone"] != zone or body["base"] != str(state["rev"]):
                return self.send(409)
            if "create" in body:
                assert body["create"] == title and not state["name"]
                state["name"] = title
            else:
                assert body["album"] == album and body["add"] == asset
                state["members"].append(asset)
            state["rev"] += 1
            return self.send(album=album, zone=zone, token=str(state["rev"]))
        return self.send(404)

with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(("127.0.0.1",0), Provider) as server:
    root = Path(work)
    ca, key = root/"local.pem", root/"local.key"
    subprocess.run(["openssl","req","-newkey","rsa:2048","-nodes","-x509","-days","1","-subj","/CN=localhost",
                    "-addext","subjectAltName=DNS:localhost","-keyout",key,"-out",ca],capture_output=True,check=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(ca,key)
    server.socket = tls.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    cmd = [exe,"account",owner,"--local-ca",ca]
    login = ["login",f"https://localhost:{server.server_port}","127.0.0.1"]
    def run(*args, data="", status=0):
        p = subprocess.run(cmd+list(args),cwd=root,input=data,text=True,capture_output=True,timeout=14)
        assert not any(s in p.stdout+p.stderr for s in (password,code,challenge,token,rotation))
        assert p.returncode == status, (args[0],p.returncode)
        results.append([args[0],p.returncode])
        return p.stdout
    state["mode"] = "redirect"
    run(*login,data=password+"\n",status=1)
    assert requests == ["/session/start"]
    for mode in ("wrong-owner","expired"):
        state["mode"] = mode
        run(*login,data=password+"\n"+code+"\n",status=1)
        run("status",status=1)
    state["mode"] = ""
    run(*login,data="incorrect\n",status=1)
    run(*login,data=password+"\n000000\n",status=1)
    run("status",status=1)
    run(*login,data=password+"\n",status=130)
    master, slave = pty.openpty()
    try:
        p = subprocess.Popen(cmd+login,cwd=root,stdin=slave,stdout=slave,stderr=slave)
        transcript = b""
        for prompt, answer in ((b"Gateway password",password),(b"Gateway verification code",code)):
            while prompt not in transcript:
                assert select.select([master],[],[],10)[0]
                transcript += os.read(master,1024)
            os.write(master, (answer+"\n").encode())
        assert p.wait(timeout=10) == 0
        results.append(["terminal",p.returncode])
        while select.select([master],[],[],0)[0]:
            transcript += os.read(master,1024)
        assert not any(v.encode() in transcript for v in (password,code,challenge,token,rotation))
    finally:
        os.close(slave)
        os.close(master)
    assert state["valid"] and zone in run("status")
    state["mode"] = "deny"
    run("renew",status=1)
    state["mode"] = ""
    run("renew")
    assert state["bearer"] == rotation
    for mode in ("malformed","leak"):
        state["mode"] = mode
        run("quota",status=1)
    state["mode"] = ""
    assert json.loads(run("quota")) == dict(capacity=100,used=30,available=70,participants=[person])
    file = root/"photo.jpg"
    file.write_bytes(content)
    (root/"link.jpg").symlink_to(file)
    run("upload",zone,root,"link.jpg",status=1)
    state["mode"] = "deny"
    upload = ["upload",zone,root,file.name]
    run(*upload,status=1)
    state["mode"] = "delay"
    p = subprocess.Popen(cmd+upload,cwd=root,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert started.wait(5)
    p.send_signal(signal.SIGTERM)
    assert p.communicate(timeout=3) == (b"",b"") and p.returncode == 130
    results.append(["cancel",p.returncode])
    assert not buffer
    state["mode"] = "interrupt"
    run(*upload,status=1)
    assert len(buffer) == 65536
    state["mode"] = ""
    assert run(*upload).strip() == "Reconciled"
    assert run(*upload).strip() == "Duplicate"
    assert offsets == [0,65536,131072] and buffer == content
    run("create",zone,"1",title,status=1)
    assert not state["name"]
    assert album in run("create",zone,"2",title)
    run("add",zone,"3",album,asset)
    run("add",zone,"3",album,asset,status=1)
    assert state["members"] == [asset]
    assert json.loads(run("albums",zone)) == [dict(id=album,name=title,parent=None,members=[asset])]
    assert run("favorite",zone,"4",asset,"true").strip() == "5"
    run("favorite",zone,"4",asset,"false",status=1)
    assert state["favorite"] and requests.count("/assets/modify") == 1
    assert json.loads(run("snapshot",zone))["token"] == "5"
    people = json.loads(run("people",zone))
    assert people == [dict(kind="person",id=person,members=[asset],cover=asset)]
    run("logout")
    assert not state["valid"] and requests.count("/session/logout") == 1
    run("status",status=1)
    assert file.read_bytes() == content
    if os.getenv("FL_DELIVERY"):
        archive = Path(os.environ["FL_ARCHIVE"])
        def digest(data):
            return hashlib.sha256(data).hexdigest()
        from option_effects import collect
        launcher=exe.with_name("ferrylight-download")
        report = dict(download=digest(launcher.read_bytes()),effects=collect(launcher),revision=os.environ["EXPECTED_SHA"], archive=digest(archive.read_bytes()),
                      program=digest(exe.read_bytes()), source=digest(content), received=digest(buffer),
                      original=digest(file.read_bytes()), offsets=offsets, post=requests, get=gets,
                      exits=results, members=len(state["members"]), revisionNumber=state["rev"],
                      favorite=state["favorite"], revoked=not state["valid"])
        Path(os.environ["FL_DELIVERY"]).write_text(json.dumps(report,sort_keys=True))
    server.shutdown()
print("PASS installed gateway MFA, recovery, cancellation, upload reconciliation and conditional albums")
