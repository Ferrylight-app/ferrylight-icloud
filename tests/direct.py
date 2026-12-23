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

if not __debug__ or os.getenv("FERRYLIGHT_TEST_VAULT") != "disposable":
    sys.exit("Requires disposable Secret Service")
exe = Path(sys.argv[1]).resolve()
sys.path.extend(map(str, (exe.parents[1] / "lib/ferrylight-direct").glob("*.whl")))
from srp import _pysrp as srp

srp.rfc5054_enable()
srp.no_username_in_x()
rnd = lambda: secrets.token_hex(16)
sha = lambda data: hashlib.sha256(data).hexdigest()
user, password, code = rnd()+"@example.invalid", rnd(), str(secrets.randbelow(900000)+100000)
owner, other = str(secrets.randbits(62)), str(2**62 + secrets.randbits(61))
zone, record, tag = rnd(), rnd(), rnd()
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
        self.wfile.write(raw)

    def serve(self):
        global token, cookie, trust, flow, verifier, trusted, favorite
        host = self.headers["Host"]
        path = self.path.split("?")[0]
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        assert password.encode() not in body
        if host == cdn and self.command == "POST":
            assert self.path == "/upload?sig="+flow and not self.headers.get("Cookie")
            boundary = self.headers["Content-Type"].split("boundary=")[1].encode()
            part = body.split(b"\r\n\r\n",1)[1]
            assert part == jpeg+b"\r\n--"+boundary+b"--\r\n"
            received.append(sha(part[:len(jpeg)]))
            return self.send(200, {"singleFile":dict(size=len(jpeg),receipt=flow,fileChecksum=received[-1])})
        data = json.loads(body or b"null")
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
                material = digest.hexdigest().encode() if mode == "sms" else digest.digest()
                key = hashlib.pbkdf2_hmac("sha256", material, salt, 12000, 32)
                n,g = srp.get_ng(srp.NG_2048, None, None)
                v = srp.long_to_bytes(pow(g, srp.gen_x(hashlib.sha256, salt, user, key), n))
                verifier = srp.Verifier(user, salt, v, base64.b64decode(data["a"]), srp.SHA256, srp.NG_2048)
                return self.send(200, dict(salt=base64.b64encode(salt).decode(), c=flow, iteration=12000,
                    b=base64.b64encode(verifier.get_challenge()[1]).decode(),
                    protocol="s2k_fo" if mode == "sms" else "s2k"), scnt=flow, **{"X-Apple-ID-Session-Id":flow})
            assert self.headers["scnt"] == self.headers["X-Apple-ID-Session-Id"] == flow
            if path.endswith("/signin/complete"):
                assert data["c"] == flow and data["accountName"] == user and not data["trustTokens"]
                if verifier.verify_session(base64.b64decode(data["m1"])) != base64.b64decode(data["m2"]):
                    return self.send(401)
                trusted = mode == "trusted"
                return self.send(200 if trusted else 409, **{"X-Apple-ID-Account-Country":"US","X-Apple-Session-Token":token})
            if path.endswith("/2sv/trust"):
                if mode == "deny":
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
            assert self.path == "/media?sig="+flow
            return self.send(200, payload)
        good = cookie and self.headers.get("Cookie") == "X-APPLE-WEBAUTH-TOKEN="+cookie
        if host == cloud:
            assert good and self.path.endswith("?dsid="+owner)
            assert data["zoneID"] == {"zoneName":zone}
            if mode == "upload":
                if path.endswith("/upload"):
                    slot, = data["tokens"]
                    assert slot["fieldName"] == "resOriginalRes" and slot["recordType"] == "CPLMaster"
                    return self.send(200, {"tokens":[dict(slot,url="https://"+cdn+"/upload?sig="+flow)]})
                if path.endswith("/modify"):
                    assert data["atomic"] and all(op["operationType"]=="create" for op in data["operations"])
                    master, asset = [op["record"] for op in data["operations"]]
                    assert asset["fields"]["masterRef"]["value"]["recordName"] == master["recordName"]
                    assert master["fields"]["resOriginalRes"]["value"]["fileChecksum"] == received[-1]
                    assert asset["recordName"] == new
                    for row in (master,asset):
                        committed[row["recordName"]] = dict(row,recordChangeTag=rnd(),zoneID=data["zoneID"])
                else:
                    assert [r["recordName"] for r in data["records"]] == list(committed)
                return self.send(200, {"records":list(committed.values())})
            if path.endswith("/modify"):
                op, = data["operations"]
                assert op["operationType"] == "update" and op["record"]["recordName"] == record
                assert op["record"]["recordChangeTag"] == tag and op["record"]["fields"]["isFavorite"]["value"] == 1
                favorite = True
            else:
                assert data["records"] == [{"recordName":record}]
            fields = {"isFavorite":{"value":int(favorite)}}
            if mode == "media":
                fields = {"resOriginalRes":{"value":{"size":len(payload),"downloadURL":"https://"+cdn+"/media?sig="+flow}}}
            return self.send(200, {"records":[dict(zoneID=data["zoneID"], recordName=record,
                recordType="CPLMaster" if mode == "media" else "CPLAsset", fields=fields,
                recordChangeTag=tag+"x" if favorite else tag)]})
        assert host == setup and path.startswith("/setup/ws/1/")
        headers = {}
        if path.endswith("/accountLogin"):
            assert data["dsWebAuthToken"] == token and data["extended_login"] is True
            if trusted:
                assert data["trustToken"] == ("" if mode in ("trusted","lost-store") else trust)
                if mode == "timeout":
                    return self.send(503)
                token, cookie = rnd(), rnd()
                if mode == "lost-store":
                    # Remove only this child's alias after the real lookup and peer rotation.
                    alias.unlink()
                headers = {"Set-Cookie":"X-APPLE-WEBAUTH-TOKEN="+cookie+"; Domain=.icloud.com; Path=/; Secure; HttpOnly",
                           "X-Apple-Session-Token":token}
        else:
            if mode == "invalidated":
                assert not good and self.headers.get("Cookie") == "X-APPLE-WEBAUTH-TOKEN="+previous
                return self.send(401)
            assert good
            if path.endswith("/logout"):
                assert data == {"trustBrowser":False,"allBrowsers":False}
                if mode == "timeout":
                    return self.send(503)
                cookie = token = None
                return self.send(200)
            if path.endswith("/getStorageUsage"):
                return self.send(200, {"storageUsageInfo":{"totalStorageInBytes":10000,"usedStorageInBytes":used}})
            assert path.endswith("/validate")
        return self.send(200, dict(dsInfo={"dsid":other if mode == "switch" else owner,"hsaVersion":2},
            hsaChallengeRequired=not trusted,hsaTrustedBrowser=trusted,isADPEnabled=mode=="adp",
            webservices={"ckdatabasews":{"url":"https://"+cloud}}), **headers)

    def do_GET(self):
        try:
            self.serve()
        except Exception:
            errors.append(case)
            self.send(500)

    do_POST = do_PUT = do_GET


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    bus = os.environ["DBUS_SESSION_BUS_ADDRESS"]
    assert bus.startswith("unix:path=")
    alias = root/"test-bus"
    ca, key = root/"local.pem", root/"key"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
                    "-addext","subjectAltName=IP:127.0.0.1","-keyout",key,"-out",ca], check=True, capture_output=True)
    server = HTTPServer(("127.0.0.1",0),Peer)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(ca,key)
    server.socket = tls.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    profile, favorite = rnd(), False
    new, received, committed = rnd(), [], {}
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
        if mode == "disconnected":
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path="+str(root/"absent")
        elif mode == "lost-store":
            alias.symlink_to(bus.split(",",1)[0].split("=",1)[1])
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path="+str(alias)
        p = subprocess.run([exe,"direct","--local-ca",ca,"--port",str(server.server_port),account,*args],
                           env=env,
                           cwd=root, input=stdin.encode(), capture_output=True, timeout=20)
        assert not errors and not p.stderr and all(s.encode() not in p.stdout for s in (user,password,code,flow,trust,token or "-",cookie or "-") if s != "-"), name
        reply = json.loads(p.stdout)
        assert (p.returncode,reply["stage"],reply["codeAccepted"],reply["ok"]) == (expected,stage,accepted,not expected), (name,p.returncode,reply["stage"])
        assert reply["authenticated"] == (not expected and stage != "logout" or stage in ("source","download","records/lookup") and bool(expected))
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
    result = run("quota",["account"],0,"quota")
    assert result["total"] == 10000 and result["used"] == used
    download = ["download",zone,record,"image.bin"]
    run("corrupt",download+["0"*64],1,"download",behavior="media")
    run("bytes",download+[sha(payload)],0,"download",behavior="media")
    assert (root/"image.bin").read_bytes() == payload
    run("exists",download+[sha(payload)],1,"download",behavior="media")
    run("upload-digest",["upload",zone,new,"new.jpg","0"*64],1,"source",behavior="upload")
    run("upload",["upload",zone,new,"new.jpg",sha(jpeg)],0,"readback",behavior="upload")
    assert received == [sha(jpeg)] and len(committed)==2
    run("favorite",["favorite",zone,record,tag],0,"records/lookup")
    assert favorite
    run("stale",["favorite",zone,record,tag],1,"records/lookup")
    run("logout",["logout"],0,"logout")
    assert cookie is None and token is None
    run("removed",["restore"],1,"vault")
    run("sms",["login","--sms","2"],0,"login",login,"sms",True)
    run("uncertain",["logout"],1,"revocation-uncertain",behavior="timeout")
    run("local-clear",["restore"],1,"vault")
    run("trusted",["login"],0,"login",credentials,"trusted")
    run("revoke",["logout"],0,"logout")
    run("second",["login"],0,"login",credentials,"trusted")
    previous = cookie
    run("lost-store",["renew"],1,"save",behavior="lost-store")
    assert previous != cookie
    run("invalidated",["restore"],1,"validate",behavior="invalidated")
    run("stale-logout",["logout"],1,"revocation-uncertain",behavior="invalidated")
    run("stale-clear",["restore"],1,"vault")
    server.shutdown()
    if "FL_DIRECT" in os.environ:
        report = dict(revision=os.environ["EXPECTED_SHA"],run=os.environ["GITHUB_RUN_ID"],
            attempt=os.environ["GITHUB_RUN_ATTEMPT"], archive=sha(Path(os.environ["FL_ARCHIVE"]).read_bytes()),
            program=sha(exe.read_bytes()), cases=cases, server=events, files=files, source=sha(payload), uploaded=received, original=sha(jpeg))
        Path(os.environ["FL_DIRECT"]).write_text(json.dumps(report))
print("PASS installed direct SRP, device and SMS challenges, session rotation, download and conditional favorite")
