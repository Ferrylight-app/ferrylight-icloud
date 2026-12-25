"""Loopback CloudKit fixtures. Requires a disposable D-Bus and keyring from tests/vault.sh."""
import hashlib
import json
import wire
import media_wire
import operations
import auth_wire
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

if os.environ.get("FERRYLIGHT_TEST_VAULT") != "disposable":
    sys.exit("run with tests/vault.sh")
calls = []
watch_requests = []
waiting, release = threading.Event(), threading.Event()
mode = "ok"
owner = "alice"
signature=os.urandom(16).hex()
canary = os.getenv("FL_VAULT", "synthetic-secret")


def asset(key):
    return dict(recordName=key, recordType="CPLAsset", fields={"masterRef": {"value": {"recordName": "m"}},
        "assetDate": {"value": 86400000 if key=="a" else 0}, "assetSubtypeV2": {"value": 3 if key=="a" else 0}})


def master():
    return dict(recordName="m", recordType="CPLMaster", fields={"itemType": {"value": "public.jpeg"}, "filenameEnc": {"type":"STRING","value":"IMG_42.JPG"},
                                                              "resOriginalVidComplRes": {"value": {"size": 6}}})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        media_wire.get(self,mode,signature)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert self.headers["Content-Type"] == "text/plain"
        if mode=="auth-wire":
            return auth_wire.handle(self,self.path.strip("/"),data)
        assert not self.headers.get("Authorization")
        if mode.startswith("pair-"):
            assert self.headers["Cookie"] in [f"X-APPLE-WEBAUTH-TOKEN={canary}-{name}" for name in ("alice","bob")]
            if mode=="pair-retry" and self.headers["Cookie"].endswith("-alice"):
                self.send_response(503)
                self.end_headers()
                return
        else:
            assert self.headers["Cookie"] == f"X-APPLE-WEBAUTH-TOKEN={canary}-{owner}"
        if self.path=="/validate":
            assert not data
            calls.append(("validate",data))
            reply={"dsInfo":{"dsid":signature},"webservices":{
                key:{"url":f"https://localhost:{server.server_port}/{key}"} for key in ("ckdatabasews","photosupload")}}
            if mode=="no-upload-service":
                del reply["webservices"]["photosupload"]
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(reply).encode())
            return
        assert self.path.startswith("/database/1/com.apple.photos.cloud/production/")
        action = self.path.split("/production/")[1]
        if action=="private/zones/list":
            watch_requests.append(time.monotonic_ns())
        calls.append((action, data))
        db, op = action.split("/", 1)
        zone = dict(zoneName="PrimarySync" if db == "private" else "SharedSync", zoneType="REGULAR_CUSTOM_ZONE")
        if db == "shared":
            zone["ownerRecordName"] = "friend"
        if mode in ("redirect", "expired"):
            self.send_response(302 if mode == "redirect" else 401)
            self.send_header("Location", "/leak")
            self.end_headers()
            return
        if mode=="watch-unavailable":
            self.send_response(503)
            self.end_headers()
            return
        if mode=="zone-timeout":
            self.close_connection=True
            return
        if mode in ("operations","wire") and data.get("phase") in ("inventory","checkpoint","publication","removal"):
            assert db=="private" and data["zoneID"]==zone
            out=operations.inventory(data,zone)
        elif mode in ("ok","operations","media-bad","media-short","media-redirect") and op=="records/lookup" and "records" in data and (
                data["records"][0]["recordName"] in ("a","master-a")):
            out=media_wire.lookup(data,mode,server.server_port,signature)
        elif mode=="operations" and op!="zones/list" and not (op=="records/query" and "query" in data):
            assert db=="private"
            out=operations.answer(op,data,zone)
            if out is None:
                self.close_connection=True
                return
        elif mode.startswith("media-") and op=="records/lookup":
            out=media_wire.lookup(data,mode,cdn.server_port,signature)
        elif mode in ("wire","partial-index","bad-count","duplicate-zone","missing-owner","revoked","repeat-asset","repeat-folder","stale-folder","orphan","no-master"):
            if op=="records/lookup":
                out={"records":[]}
            else:
                out=wire.answer(db,op,data,mode)
        elif mode == "echo":
            out = {"zones":[{"zoneID":{"zoneName":canary + "-" + owner}}]}
        elif op == "records/modify":
            assert db == "private" and data["zoneID"] == zone and data["atomic"] is True
            assert data["operations"] == [{"operationType":"update","record":{"recordName":"b","recordType":"CPLAsset",
                "recordChangeTag":"v1","fields":{"isFavorite":{"type":"INT64","value":1}}}}]
            if mode == "disconnect":
                self.close_connection = True
                return
            ack = dict(asset("b"), zoneID=zone, recordChangeTag="v2")
            ack["fields"]["isFavorite"] = {"value":1}
            if mode == "conflict":
                ack["serverErrorCode"] = "CONFLICT"
            if mode == "foreign":
                ack["zoneID"] = {"zoneName":"SharedSync"}
            if mode == "mismatch":
                ack["recordName"] = "a"
            out = {"records":[] if mode == "partial" else [ack]}
        elif op == "zones/list":
            assert data == {}
            out = {"zones": [{"zoneID": zone}, {"deleted": True}, {"serverErrorCode": "NOT_FOUND"}]}
        elif op == "changes/zone":
            request, = data["zones"]
            assert request["zoneID"] == zone and request["reverse"] is False
            token = request["syncToken"]
            first = token == "t0"
            assert token in ("t0", "t1", "t2")
            if token=="t1" and mode=="stall":
                waiting.set()
                release.wait(12)
                return
            if token=="t1" and mode=="feed-failure":
                self.close_connection=True
                return
            changes = [dict(recordType="CPLAsset", recordName="new")] if first else [dict(recordName="a", deleted=True)]
            if mode == "write" and first:
                changes[0]["recordName"] = "b"
            answer = dict(zoneID=zone, records=changes, moreComing=first, syncToken="t1" if first else "t2")
            if token=="t2":
                answer["records"]=[]
            if mode=="missing-zone":
                del answer["zoneID"]
            if mode == "stale" and not first:
                answer = dict(serverErrorCode="CHANGE_TOKEN_EXPIRED")
            if mode == "cycle":
                answer["syncToken"] = token
            if mode == "wrong-zone":
                answer["zoneID"] = {"zoneName": "foreign"}
            out = {"zones": [answer]}
        elif op == "records/lookup":
            assert data["zoneID"] == zone
            key, = data["records"]
            key = key["recordName"]
            assert key in ("new", "m", "b")
            row = asset("new") if key == "new" else master()
            if key == "b":
                changed = any(a.endswith("records/modify") for a, _ in calls)
                row = dict(asset("b"), recordChangeTag="v2" if changed else "v1")
                row["fields"]["isFavorite"] = {"value":int(changed)}
            out = {"records": [] if mode == "missing" else [row]}
        else:
            assert op == "records/query" and data["zoneID"] == zone
            query = data["query"]
            if query["recordType"] == "CheckIndexingState":
                out = {"records": [{"fields": {"state": {"value": "RUNNING" if mode == "busy" else "FINISHED"}}}]}
            else:
                assert query["recordType"] == "CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted"
                fields = {r["fieldName"]: r["fieldValue"]["value"] for r in query["filterBy"]}
                assert fields["direction"] == "ASCENDING" and data["resultsLimit"] == 200
                rank = fields["startRank"]
                if rank == 0:
                    out = dict(records=[master(), asset("a"), asset("b")], continuationMarker="opaque")
                    if mode == "split-snapshot":
                        out["syncToken"] = "previous"
                elif rank == 2:
                    assert data["continuationMarker"] == "opaque"
                    out = dict(records=[master(), asset("b")])
                    if mode == "marker":
                        out["continuationMarker"] = "opaque"
                else:
                    assert rank == 3 and "continuationMarker" not in data
                    out = dict(records=[], syncToken="t0")
        # Standard record metadata and signed resources on both endpoints.
        if op in ("records/query","records/lookup") and mode in ("ok","operations"):
            for record in out.get("records",[]):
                if record.get("recordName") not in ("a","m","master-a"):
                    continue
                record.setdefault("zoneID",zone)
                record.setdefault("recordChangeTag","v1")
                values=record["fields"]
                if record["recordType"]=="CPLAsset":
                    values.setdefault("assetDate",{"value":86400000})
                elif record["recordType"]=="CPLMaster":
                    for key in ("resOriginalRes","resJPEGThumbRes"):
                        values.setdefault(key,{"value":dict(size=len(media_wire.SMALL),
                            downloadURL=f"https://localhost:{server.server_port}/media/a?sig={signature}",
                            fileChecksum="fixture",sha256=hashlib.sha256(media_wire.SMALL).hexdigest())})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(out).encode())


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def provision(name, profile):
    session = dict(owner=profile, origin=f"https://localhost:{server.server_port}",
                   expires=int(time.time()) + 600, token=canary + "-" + profile)
    subprocess.run(["secret-tool", "store", "--label=fixture", "application", "ferrylight-cloud-test", "profile", name],
                   check=True, input=json.dumps(session), text=True)


def run(*args, code=0, ca="ca"):
    calls.clear()
    result = subprocess.run([sys.argv[1], "-u", owner, "--test-ca", str(root / ca), *args],
                            timeout=12, capture_output=True, text=True)
    assert result.returncode == code, (mode, code, result.stderr)
    assert not any(v in result.stderr + result.stdout for v in (signature,canary, "opaque", "t0", "t1", "t2"))
    if code:
        assert not result.stdout
    else:
        from option_runs import observed
        assert not result.stderr
        observed(args)
    return result.stdout


with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
    root = Path(tmp)
    for name in ("ca", "foreign"):
        openssl("req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", root / (name + ".key"),
                "-out", root / name, "-days", "1", "-subj", "/CN=Temporary CA")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server.socket = ctx.wrap_socket(server.socket, server_side=True)

    def serve(name, days="1"):
        openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=" + name,
                "-keyout", root / "key", "-out", root / "csr")
        (root / "ext").write_text("subjectAltName=DNS:" + name + (",IP:127.0.0.1" if name=="localhost" else ""))
        openssl("x509", "-req", "-in", root / "csr", "-CA", root / "ca", "-CAkey", root / "ca.key",
                "-CAcreateserial", "-out", root / "cert", "-days", days, "-extfile", root / "ext")
        ctx.load_cert_chain(root / "cert", root / "key")

    serve("wrong.invalid")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    provision("alice", "alice")
    provision("bob", "bob")
    run("--list-libraries", code=1)
    assert not calls
    serve("localhost", "-1")
    run("--list-libraries", code=1)
    assert not calls
    serve("localhost")
    mode="auth-wire"
    auth_wire.exercise(root,server.server_port)
    import automation_wire
    automation_wire.exercise(root,server.server_port)
    mode="operations"
    operations.exercise(root,owner,canary,calls)
    mode="ok"
    run("--list-libraries", ca="foreign", code=1)
    assert not calls
    def mobile(*args,code=0):
        calls.clear()
        cmd=[sys.argv[1],"--mobile",*args,"-u",owner,"--test-ca",str(root/"ca")]
        p=subprocess.run(cmd,capture_output=True,stdin=subprocess.DEVNULL,text=True,timeout=10)
        assert p.returncode==code and canary not in p.stdout+p.stderr
        if code:
            assert not calls and not p.stdout and p.stderr=="Invalid arguments\n"
        else:
            assert not p.stderr and calls
        return p.stdout
    assert mobile("live-check")==run("--list-libraries")=="PrimarySync\nSharedSync\n"
    media_wire.requests.clear()
    report=json.loads(mobile("contract-check","--session",owner))
    assert report==dict(status="ok",exitCode=0,reason="",step="done",shape=sorted(set(report["shape"])))
    assert not any(secret in str(report) for secret in (signature,canary,"same.jpg","IMG_42.JPG","localhost"))
    assert "validate HTTP 200" in report["shape"] and ("validate",{}) in calls
    assert "records/query syncToken: string" in report["shape"]
    for endpoint in ("records/query","records/lookup"):
        assert f"{endpoint} records[CPLMaster].fields.resJPEGThumbRes.value.size: number" in report["shape"]
    assert media_wire.requests==[(0,len(media_wire.SMALL)-1)]
    for mode in ("media-bad","media-short","media-redirect","busy","marker","no-upload-service"):
        invalid=[sys.argv[1],"--mobile","contract-check","--session",owner,"-u",owner,"--test-ca",str(root/"ca")]
        p=subprocess.run(invalid,capture_output=True,timeout=12)
        assert p.returncode==1 and not p.stdout and signature.encode() not in p.stderr
        dest=root/"incoming"
        upload=["--upload",str(dest),"--confirm-write"]
        count=operations.commits
        p=subprocess.run(invalid[:-4]+upload+invalid[-4:],input=b'{"names":["video"]}',capture_output=True,timeout=12)
        assert p.returncode==1 and not p.stdout and signature.encode() not in p.stderr
        assert operations.commits==count and not any(op.endswith("assets/reserve") for op,_ in calls)
    mode="ok"
    media_wire.lookups.clear()
    media_wire.requests.clear()
    import mobile_positive
    if mobile_positive.active():
        calls.clear()
        proc,context=mobile_positive.run("contract",sys.argv[1],["contract-check","--session",owner],
                                         ["-u",owner,"--test-ca",str(root/"ca")])
        assert json.loads(proc.stdout)==report and media_wire.requests==[(0,len(media_wire.SMALL)-1)]
        mobile_positive.record(proc,context,restore=mobile_positive.restored(calls),media=len(media_wire.requests))
        media_wire.lookups.clear()
        media_wire.requests.clear()
    mobile("contract-check","--session","bob",code=2)
    mobile("live-check","--album-add","album","a",code=2)
    mobile("live-check","--album-add","album","a","--logout","--confirm-write",code=2)
    rows = json.loads(run("--library", "SharedSync", "--refresh"))
    assert [a["id"] for a in rows] == ["b", "new"] and all(a["live"] for a in rows)
    assert json.loads(run("--recent", "1"))[0]["id"] == "a"
    assert json.loads(run("--skip-photos")) == []
    assert [r["id"] for r in json.loads(run("--skip-screenshots"))] == ["b"]
    assert not json.loads(run("--exclude-filename", "*.jpg"))
    assert [r["id"] for r in json.loads(run("--skip-created-before","1970-01-01T00:00:00.001Z"))]==["a"]
    assert [r["id"] for r in json.loads(run("--skip-created-after","1970-01-01T00:00:00.001Z"))]==["b"]
    run("--skip-created-before", "2024-02-31", code=2)
    assert not calls
    if os.environ.get("COMPARE_REFERENCE") == "1":
        from behavior import compare
        compare(run, asset, master)
    for mode in ("busy", "marker", "split-snapshot", "wrong-zone", "cycle", "stale", "missing", "redirect"):
        run("--refresh", code=1)
        if mode == "redirect":
            assert len(calls) == 1
    mode = "ok"
    def select_media(value):
        global mode
        mode=value
        media_wire.requests.clear()
        media_wire.lookups.clear()
        return calls
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as cdn:
        cdn.socket=ctx.wrap_socket(cdn.socket,server_side=True)
        threading.Thread(target=cdn.serve_forever,daemon=True).start()
        media_wire.compare(run,select_media,root,owner,signature,cdn.server_port)
        operations.retention(run,select_media,root,cdn.server_port,owner,canary,media_wire.SMALL)
        cdn.shutdown()
    mode="ok"
    select_media.watch_requests=watch_requests
    automation_wire.watch(root,owner,canary,select_media)
    provision("alice","alice")
    calls.clear()
    cache=root/"cache"
    cache.mkdir(mode=0o700)
    opts=("--cache",str(cache))
    run(*opts,"--offline",code=1)
    assert not calls
    original=run(*opts)
    assert [a["id"] for a in json.loads(original)]==["a","b"]
    assert run(*opts,"--offline")==original and not calls
    assert run(*opts,"--queue-refresh")==original and not calls
    state=cache/"ferrylight.state"
    pending=state.read_bytes()
    assert canary.encode() not in pending and state.stat().st_mode & 0o077==0
    assert run(*opts,"--queue-refresh")==original and state.read_bytes()==pending
    for mode in ("missing","wrong-zone","cycle","stale","missing-zone","feed-failure"):
        run(*opts,code=1)
        assert state.read_bytes()==pending
        assert run(*opts,"--offline")==original and not calls
    owner="bob"
    run(*opts,"--offline",code=1)
    assert not calls and state.read_bytes()==pending
    owner="alice"
    mode="stall"
    waiting.clear()
    child=subprocess.Popen([sys.argv[1],"-u",owner,"--test-ca",str(root/"ca"),*opts],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        assert waiting.wait(10)
    finally:
        child.kill()
        assert child.communicate(timeout=5)==(b"",b"")
        release.set()
    assert state.read_bytes()==pending
    mode="ok"
    updated=run(*opts)
    assert [a["id"] for a in json.loads(updated)]==["b","new"]
    assert [data["zones"][0]["syncToken"] for op,data in calls if op.endswith("changes/zone")]==["t0","t1"]
    assert run(*opts)==updated and not calls
    committed=state.read_bytes()
    assert run(*opts,"--refresh")==updated
    assert [data["zones"][0]["syncToken"] for op,data in calls if op.endswith("changes/zone")]==["t2"]
    assert state.read_bytes()==committed
    state.write_bytes(committed[:-1])
    run(*opts,"--offline",code=1)
    assert not calls
    state.write_bytes(committed)
    run(*opts,"--library","SharedSync","--offline",code=1)
    assert not calls
    print("PASS scoped offline queue, killed delta recovery and exact cursor replay")
    mode="wire"
    wire.compare(run)
    assert json.loads(mobile("live-check","--albums"))["names"]==json.loads(run("--list-albums"))
    if mobile_positive.active():
        calls.clear()
        proc,context=mobile_positive.run("albums",sys.argv[1],["live-check","--albums"],
                                         ["-u",owner,"--test-ca",str(root/"ca")])
        restored=mobile_positive.restored(calls)
        assert json.loads(proc.stdout)["names"]==json.loads(run("--list-albums"))
        mobile_positive.record(proc,context,restore=restored)
    run("--library","not-here","--crawl",code=1)
    mode="zone-timeout"
    run("--inspect-libraries",code=1)
    mode="revoked"
    assert len(json.loads(run("--inspect-libraries")))==2
    mode="partial-index"
    assert all(not z["indexed"] and z["count"] is None for z in json.loads(run("--inspect-libraries")))
    run("--crawl",code=1)
    for mode in ("bad-count","duplicate-zone","missing-owner","repeat-asset","no-master"):
        run("--crawl",code=1)
    for mode in ("repeat-folder","stale-folder","orphan"):
        run("--list-albums",code=1)
    print("PASS HTTPS library inventory, folder cursors and complete phase validation")
    mode = "echo"
    run("--list-libraries", code=1)
    for mode in ("write","conflict","foreign","partial","disconnect","mismatch","unconfirmed"):
        answer = run("--test-favorite","b",code=0 if mode=="write" else 1)
        assert sum(a.endswith("records/modify") for a, _ in calls) == 1
        if mode == "write":
            assert [(r["id"],r["favorite"]) for r in json.loads(answer)] == [("b", True)]
    run("--test-favorite","absent",code=1)
    assert not any(a.endswith("records/modify") for a,_ in calls)
    run("--test-favorite","b","--refresh",code=2)
    assert not calls
    assert subprocess.run([sys.argv[1],"-u",owner,"--test-favorite","b"],capture_output=True,timeout=5).returncode == 2
    print("PASS loopback conditional favorite, reconciliation and uncertain write refusal")
    mode = "expired"
    run("--list-libraries", code=1)
    mode = "ok"
    run("--list-libraries", code=1)
    assert not calls
    owner = "bob"
    assert run("--list-libraries")
    run("--logout")
    run("--list-libraries", code=1)
    assert not calls
    run("--list-libraries", "--session", "ignored", code=2)
    assert not calls
    provision("bob", "alice")
    run("--list-libraries", code=1)
    assert not calls
    server.shutdown()
print("PASS direct queries, lookup, deltas, TLS trust and hostname rejection, redirects, Secret Service isolation")
