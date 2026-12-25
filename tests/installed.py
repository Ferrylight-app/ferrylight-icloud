"""Fresh HTTPS provider. No reference observations, scripts or checkout in the client's cwd."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import signal
import subprocess
import sys
import tempfile
import threading
import time

if os.getenv("FERRYLIGHT_TEST_VAULT") != "disposable":
    sys.exit("Requires tests/vault.sh")
bin_dir = Path(sys.argv[1]).resolve()
host = Path(sys.argv[2]).resolve()
classpath = sys.argv[3]
owner = "p" + secrets.token_hex(4)
secret = secrets.token_hex(24)
media = secrets.token_bytes(1048576 + 37)
asset = secrets.token_hex(12)
filename = asset + ".jpg"
requests = []
mode = "ok"


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, payload):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.headers.get("Cookie") or self.headers.get("Authorization") or self.path != "/media/" + asset:
            return self.send(403, b"")
        start, end = map(int, self.headers["Range"][6:].split("-"))
        requests.append(("range", start, end))
        if mode == "interrupt" and start:
            return self.send(503, secret.encode())
        body = media[start:end+1]
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(media)}")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(bytes(len(body)) if mode == "corrupt" else body)

    def do_POST(self):
        if self.headers.get("Cookie") != "X-APPLE-WEBAUTH-TOKEN=" + secret:
            return self.send(401, b"")
        if mode == "expire":
            return self.send(421, secret.encode())
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        op = self.path.removeprefix("/database/1/com.apple.photos.cloud/production/")
        requests.append((op,))
        if op in ("private/zones/list", "shared/zones/list"):
            zones = [{"zoneID":{"zoneName":"PrimarySync"}}] if op.startswith("private") else []
            return self.send(200, dict(zones=zones))
        master = dict(recordName="m",recordType="CPLMaster",fields={
            "itemType":{"value":"public.jpeg"}, "filenameEnc":{"value":filename, "type":"STRING"},
            "resOriginalRes":{"value":dict(size=len(media),sha256=hashlib.sha256(media).hexdigest(),
                                           downloadURL=origin+"/media/"+asset)}})
        photo = dict(recordName=asset,recordType="CPLAsset",fields={
            "assetDate":{"value":123456789}, "masterRef":{"value":{"recordName":"m"}}})
        if op == "private/records/lookup":
            if mode == "hidden":
                photo["fields"]["isHidden"] = {"value":1}
            return self.send(200, dict(records=[{"m":master,asset:photo}[r["recordName"]] for r in data["records"]]))
        if op == "private/changes/zone":
            zone, = data["zones"]
            token = zone["syncToken"]
            if mode=="stale":
                return self.send(200, {"zones":[{"serverErrorCode":"CHANGE_TOKEN_EXPIRED"}]})
            assert token in ("checkpoint","next")
            changes=[dict(recordName=asset,deleted=True)] if token=="checkpoint" else []
            return self.send(200,dict(zones=[dict(zoneID=zone["zoneID"],records=changes,moreComing=False,syncToken="next")]))
        if op != "private/records/query":
            return self.send(400, b"")
        if data["query"]["recordType"] == "CheckIndexingState":
            return self.send(200, {"records":[{"fields":{"state":{"value":"FINISHED"}}}]})
        filters = {f["fieldName"]:f["fieldValue"]["value"] for f in data["query"]["filterBy"]}
        if not filters["startRank"]:
            return self.send(200, dict(records=[master,photo],continuationMarker=asset))
        if filters["startRank"] != 1 or data.get("continuationMarker") != asset:
            return self.send(400, b"")
        self.send(200,dict(records=[],syncToken="checkpoint"))


with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1",0), Provider) as server:
    root = Path(tmp)
    ca = root/"local.pem"
    key = root/"local.key"
    subprocess.run(["openssl","req","-newkey","rsa:2048","-nodes","-x509","-days","1","-subj","/CN=localhost",
                    "-addext","subjectAltName=DNS:localhost","-keyout",key,"-out",ca],capture_output=True,check=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(ca,key)
    server.socket = tls.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    origin = f"https://localhost:{server.server_port}"
    session = dict(owner=owner,origin=origin,token=secret,expires=int(time.time())+600)
    subprocess.run(["secret-tool","store","--label=disposable","application","ferrylight-cloud-test","profile",owner],
                   input=json.dumps(session),text=True,check=True)
    def run(*cmd, code=0):
        p = subprocess.run(cmd,cwd=root,capture_output=True,stdin=subprocess.DEVNULL,text=True,timeout=45)
        assert secret not in p.stdout+p.stderr
        assert p.returncode == code, (Path(cmd[0]).name,code,p.returncode)
        return p.stdout

    common = ["-u",owner,"--test-ca",ca]
    native = [bin_dir/"ferrylight-cloud",*common]
    assert run(host,owner,"--test-ca",ca) == "PrimarySync 1\n"
    assert json.loads(run(*native))[0]["id"] == asset
    cache = root/"cache"
    cache.mkdir(mode=0o700)
    before = run(*native,"--cache",cache)
    assert asset in before
    requests.clear()
    assert run(*native,"--cache",cache,"--offline") == before and not requests
    sync = [bin_dir/"ferrylight-download","sync",*common,"-d",cache]
    run(*sync,"-u",owner,"-d",cache,code=2)
    assert not requests
    mode = "stale"
    run(*sync,code=1)
    assert run(*native,"--cache",cache,"--offline") == before
    mode = "ok"
    run(*sync)
    assert ("private/changes/zone",) in requests
    assert json.loads(run(*native,"--cache",cache,"--offline")) == []
    run(*sync)
    # A missing second profile must not prevent the valid profile from syncing.
    other = root/"other"
    other.mkdir(mode=0o700)
    requests.clear()
    run(*sync,"-u","missing","-d",other,code=1)
    assert ("private/changes/zone",) in requests and not list(other.iterdir())
    requests.clear()
    with subprocess.Popen([*sync,"--watch-with-interval","60"],cwd=root,stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
        try:
            until = time.monotonic()+15
            while ("private/changes/zone",) not in requests:
                assert time.monotonic()<until and child.poll() is None
                time.sleep(.02)
            child.send_signal(signal.SIGTERM)
            stdout, stderr = child.communicate(timeout=10)
            assert child.returncode==130 and not stdout and secret.encode() not in stderr
        finally:
            if child.poll() is None:
                child.kill()
    run(*sync)
    dest = root/"jvm"
    dest.mkdir(mode=0o700)
    assert json.loads(run("java","-cp",classpath,"KotlinConsumerKt",bin_dir,owner,ca,asset,dest)) == [filename]
    assert (dest/filename).read_bytes() == media
    assert [r[1] for r in requests if r[0]=="range"] == [0,1048576]
    dest = root/"batch"
    dest.mkdir(mode=0o700)
    cli = [bin_dir/"ferrylight-download","cloud",*common,"--download-visible","-d",dest]
    requests.clear()
    assert json.loads(run(*cli,"--recent","1","--dry-run")) == [asset]
    assert json.loads(run(*cli,"--exclude-filename","*.JPG")) == []
    assert not list(dest.iterdir()) and not any(r[0]=="range" for r in requests)
    requests.clear()
    run(*cli,"--download",asset,code=2)
    assert not requests
    mode = "hidden"
    run(*cli,code=1)
    assert not list(dest.iterdir())
    mode = "interrupt"
    run(*cli,code=1)
    assert not (dest/filename).exists()
    requests.clear()
    mode = "ok"
    assert json.loads(run(*cli)) == [filename]
    assert [r[1] for r in requests if r[0]=="range"] == [1048576]
    assert (dest/filename).read_bytes() == media
    requests.clear()
    assert json.loads(run(*cli)) == [filename] and not any(r[0]=="range" for r in requests)
    dest2 = root/"bad"
    dest2.mkdir(mode=0o700)
    mode = "corrupt"
    run(*native,"--download",asset,"-d",dest2,code=1)
    assert not (dest2/filename).exists()
    mode = "expire"
    run(*native,"--auth-only",code=1)
    mode = "ok"
    run(*native,"--auth-only",code=1)
    server.shutdown()
    print("PASS isolated installed Rust host, Kotlin consumer and filtered HTTPS resume")
