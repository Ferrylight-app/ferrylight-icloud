"""Direct iCloud web client. Protocol reference icloudpd 1.36.2 (icloudpd-LICENSE.md)."""
import argparse
import base64
import getpass
import hashlib
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
import uuid
import warnings

AUTH = "idmsa.apple.com"
SETUP = "setup.icloud.com"
HOME = "https://www.icloud.com"
WIDGET = "d39ba9916b7251055b22c7f910e2ea796ee65e98b2ddecea8f5dde8d9d1a815d"
MAX = 2 ** 20


def check(ok):
    if not ok:
        raise ValueError()


def read(label):
    if sys.stdin.isatty():
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass(label + ": ")
    else:
        raw = sys.stdin.buffer.readline(4097)
        if not raw:
            raise EOFError()
        check(raw.endswith(b"\n"))
        value = raw.rstrip(b"\r\n").decode()
    check(0 < len(value) <= 4096 and value.isprintable())
    return value


def b64(data):
    return base64.b64encode(data).decode()


class Session:
    def __init__(self, args):
        self.args = args
        self.result = {"stage": "vault", "codeAccepted": False, "authenticated": False}
        check(bool(args.local_ca) == (args.port is not None))
        check(re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", args.profile))
        scope = "icloud"
        self.tls = ssl.create_default_context(cafile=args.local_ca)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        if args.local_ca:
            check(1024 <= args.port <= 65535)
            scope = hashlib.sha256(Path(args.local_ca).read_bytes()).hexdigest() + "-" + str(args.port)
        self.tool = "secret-tool" if args.local_ca else "/usr/bin/secret-tool"
        self.key = ["application", "ferrylight-direct", "scope", scope, "profile", args.profile]
        self.lease = socket.socket(socket.AF_UNIX)
        self.lease.bind("\0fl-direct-" + hashlib.sha256(str(self.key).encode()).hexdigest())
        self.cookies = http.cookiejar.CookieJar()
        self.frame = "auth-" + str(uuid.uuid4())
        self.state = {}
        self.owner = None

    def vault(self, verb, data=b""):
        opts = ["--label=Ferrylight direct session"] if verb == "store" else []
        p = subprocess.run([self.tool, verb, *opts, *self.key], input=data, capture_output=True, timeout=10)
        check(not p.stderr and len(p.stdout) <= 65536)
        if verb == "lookup" and p.returncode == 1 and not p.stdout:
            return None
        check(p.returncode == 0)
        if verb == "lookup":
            return json.loads(p.stdout)

    def save(self):
        self.result["stage"] = "save"
        self.cookies.clear_expired_cookies()
        self.state["cookies"] = [vars(c) for c in self.cookies if not c.is_expired()]
        check(any(c.name == "X-APPLE-WEBAUTH-TOKEN" and c.secure and c.value
                  and c.domain.lstrip(".") == "icloud.com" for c in self.cookies))
        data = json.dumps(self.state).encode()
        check(len(data) <= 65536)
        self.vault("store", data)
        check(self.vault("lookup") == self.state)

    def connection(self, host):
        return http.client.HTTPSConnection("127.0.0.1" if self.args.local_ca else host,
                                           self.args.port or 443, context=self.tls, timeout=12)

    def call(self, step, host, path, body=None, method="POST", allowed=(200,)):
        self.result["stage"] = step
        headers = {"Host": host, "Content-Type": "application/json", "Accept": "application/json",
                   "Origin": HOME, "Referer": HOME + "/", "User-Agent": "Mozilla/5.0 Ferrylight"}
        if host == AUTH:
            path = "/appleauth/auth" + path
            headers.update({"X-Apple-OAuth-Client-Id": WIDGET, "X-Apple-Widget-Key": WIDGET,
                            "X-Apple-OAuth-State": self.frame, "X-Apple-Frame-Id": self.frame,
                            "X-Apple-OAuth-Response-Mode": "web_message", "X-Apple-OAuth-Response-Type": "code",
                            "X-Apple-OAuth-Redirect-URI": HOME, "X-Apple-OAuth-Client-Type": "firstPartyAuth",
                            "X-Apple-OAuth-Require-Grant-Code": "true"})
            for key in ("scnt", "X-Apple-ID-Session-Id"):
                if key in self.state:
                    headers[key] = self.state[key]
        elif host == SETUP:
            path = "/setup/ws/1" + path
        req = urllib.request.Request("https://" + host + path)
        self.cookies.add_cookie_header(req)
        if req.has_header("Cookie"):
            headers["Cookie"] = req.get_header("Cookie")
        conn = self.connection(host)
        try:
            payload = b"" if isinstance(body,bytes) else json.dumps(body).encode()
            conn.request(method, path, None if method == "GET" else payload, headers)
            ans = conn.getresponse()
            check(ans.status in allowed)
            data = ans.read(MAX + 1)
            check(len(data) <= MAX)
            self.cookies.extract_cookies(ans, req)
            if host in (AUTH, SETUP):
                for key in ("scnt", "X-Apple-ID-Session-Id", "X-Apple-ID-Account-Country",
                            "X-Apple-Session-Token", "X-Apple-TwoSV-Trust-Token"):
                    if ans.getheader(key):
                        self.state[key] = ans.getheader(key)
            value = json.loads(data) if data else {}
            if step == "commit":
                check(isinstance(value,list) and len(value)==1)
                return ans.status,value
            check(isinstance(value, dict) and not value.get("serviceErrors") and not value.get("errorCode"))
            return ans.status, value
        finally:
            conn.close()

    def signin(self):
        self.result["stage"] = "credentials"
        user = read("Apple ID")
        if self.args.local_ca:
            check(user.endswith("@example.invalid"))
        local, peer = socket.socketpair()
        local.settimeout(30)

        def frame(value):
            local.sendall(len(value).to_bytes(4,"big")+value)

        def receive(length):
            check(0 < length <= 256)
            data = bytearray()
            while len(data)<length:
                chunk=local.recv(length-len(data))
                check(chunk)
                data.extend(chunk)
            return bytes(data)

        # Only the parent and the installed Rust client share this anonymous socket.
        with subprocess.Popen([sys.argv[1],"--signin-socket"], stdin=peer,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as child, local:
            peer.close()
            frame(user.encode())
            a = receive(int.from_bytes(receive(4),"big"))
            _, reply = self.call("init", AUTH, "/signin/init",
                                 {"accountName": user, "a": b64(a), "protocols": ["s2k", "s2k_fo"]})
            check(reply["protocol"] in ("s2k", "s2k_fo"))
            rounds = reply["iteration"]
            check(type(rounds) is int and 1 <= rounds <= 1000000)
            salt = base64.b64decode(reply["salt"], validate=True)
            server = base64.b64decode(reply["b"], validate=True)
            check(1 <= len(salt) <= 128 and 1 <= len(server) <= 256)
            frame(reply["protocol"].encode())
            frame(salt)
            frame(server)
            local.sendall(rounds.to_bytes(4,"big"))
            self.result["stage"] = "credentials"
            frame(read("Password").encode())
            proof = receive(64)
            check(child.wait(timeout=5)==0)
        status, _ = self.call("complete", AUTH, "/signin/complete?isRememberMeEnabled=true",
                              {"accountName": user, "m1": b64(proof[:32]), "m2": b64(proof[32:]),
                               "c": reply["c"], "rememberMe": True, "trustTokens": []}, allowed=(200, 409))
        return status == 409

    def challenge(self):
        sms = self.args.sms
        phone = {"phoneNumber": {"id": sms}, "mode": "sms"} if sms else {}
        path = "/verify/phone" if sms else "/verify/trusteddevice/securitycode"
        if sms or self.args.resend:
            self.call("send", AUTH, path, phone, "PUT", (200, 204))
        self.result["stage"] = "code"
        code = read("Verification code")
        check(re.fullmatch("[0-9]{6}", code))
        status, reply = self.call("verify", AUTH, path + ("/securitycode" if sms else ""),
                                  dict(phone, securityCode={"code": code}), allowed=(200, 204, 409))
        security = reply.get("securityCode", {})
        check(not any(security.get(k) for k in ("tooManyCodesValidated", "securityCodeLocked")))
        check(security.get("valid", True) is True and (status != 409 or sms and security.get("valid") is True))
        self.result["codeAccepted"] = True
        self.call("trust", AUTH, "/2sv/trust", method="GET", allowed=(200, 204))

    def account(self, renew):
        if renew:
            _, value = self.call("account", SETUP, "/accountLogin", {
                "accountCountryCode": self.state["X-Apple-ID-Account-Country"],
                "dsWebAuthToken": self.state["X-Apple-Session-Token"], "extended_login": True,
                "trustToken": self.state.get("X-Apple-TwoSV-Trust-Token", "")})
        else:
            _, value = self.call("validate", SETUP, "/validate")
        owner = str(value["dsInfo"]["dsid"])
        check(re.fullmatch("[0-9]{1,24}", owner) and self.owner in (None, owner))
        self.owner = self.state["owner"] = owner
        check(not value.get("isWebAccessBlocked") and not value.get("isADPEnabled"))
        if value.get("hsaChallengeRequired") or value.get("hsaTrustedBrowser") is not True:
            return False
        url = value["webservices"]["ckdatabasews"]["url"]
        check(re.fullmatch(r"https://(?:p[0-9]{2,3}-)?ckdatabasews\.icloud\.com", url))
        self.upload_url = value["webservices"].get("photosupload",{}).get("url","")
        self.host = urllib.parse.urlsplit(url).hostname
        return True

    def run(self):
        action = self.args.operation
        saved = self.vault("lookup")
        if action == "login":
            check(saved is None)
            pending = self.signin()
            trusted = self.account(True)
            if pending or not trusted:
                self.challenge()
                check(self.account(True))
        else:
            check(saved)
            self.state = saved
            self.owner = saved["owner"]
            for row in saved["cookies"]:
                c = dict(row)
                c["rest"] = c.pop("_rest")
                self.cookies.set_cookie(http.cookiejar.Cookie(**c))
            if action == "logout":
                self.vault("clear")
                check(self.vault("lookup") is None)
                self.result["stage"] = "revocation-uncertain"
                _, reply = self.call("revocation-uncertain", SETUP, "/logout",
                          {"trustBrowser": False, "allBrowsers": False}, allowed=(200, 204))
                check(reply.get("success", True) is True)
                self.result["stage"] = "logout"
                return
            if action != "renew":
                check(any(c.name == "X-APPLE-WEBAUTH-TOKEN" and not c.is_expired() for c in self.cookies))
            check(self.account(action == "renew"))
        self.save()
        self.result["authenticated"] = True
        self.result["stage"] = action
        if action == "account":
            _, reply = self.call("quota", SETUP, "/storageUsageInfo?dsid="+self.owner,b"")
            quota = reply["storageUsageInfo"]
            total, used = quota["totalStorageInBytes"], quota["usedStorageInBytes"]
            check(type(total) is type(used) is int and 0 <= used <= total <= 2**63-1)
            members = reply.get("familyStorageUsageInfo",{}).get("familyMembers",[])
            check(isinstance(members,list) and len(members)<=64)
            amounts = [m["usageInBytes"] for m in members]
            check(all(type(n) is int and 0<=n<=total for n in amounts))
            result=dict(total=total, used=used, familyBytes=amounts)
            if self.args.shared:
                zone, share_owner = map(identifier,self.args.shared)
                check(zone.startswith("SharedSync-"))
                scope = dict(zoneName=zone, ownerRecordName=share_owner, zoneType="REGULAR_CUSTOM_ZONE")
                _, page=self.call("participants",self.host,
                    "/database/1/com.apple.photos.cloud/production/shared/records/lookup?dsid="+self.owner,
                    dict(zoneID=scope,records=[dict(recordName="cloudkit.zoneshare")]))
                share,=page["records"]
                check(share["zoneID"]==scope and share["recordName"]=="cloudkit.zoneshare")
                check(not share.get("deleted") and not share.get("serverErrorCode"))
                identities=set()
                def visit(node):
                    if isinstance(node,dict):
                        if "userIdentity" in node:
                            identities.add(identifier(node["userIdentity"]["userRecordName"]))
                        for child in node.values():
                            visit(child)
                    elif isinstance(node,list):
                        for child in node:
                            visit(child)
                visit(share)
                check(0<len(identities)<=256)
                result["participantCount"]=len(identities)
            self.result.update(result)
        elif action in ("download", "favorite", "upload", "delta", "catalog", "plan-restore", "restore-asset", "rename-album"):
            media(self)


def identifier(value):
    check(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value))
    return value


def signed(url):
    parsed = urllib.parse.urlsplit(url)
    check(parsed.scheme == "https" and re.fullmatch(r"[a-z0-9-]+\.(?:icloud-content|icloud)\.com", parsed.netloc))
    return parsed.hostname, urllib.parse.urlunsplit(("", "", parsed.path, parsed.query, ""))


def upload(session, library):
    """Use a stable operation ID. A lost registration response requires reconciliation."""
    import stat
    args = session.args
    session.result["stage"] = "source"
    check(args.zone == "PrimarySync")
    group = str(uuid.UUID(args.record))
    check(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,160}\.(?:jpg|jpeg|mov|mp4)", args.name, re.I))
    with os.fdopen(os.open(args.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 16*MAX)
        content = f.read(info.st_size+1)
    check(len(content) == info.st_size and hashlib.sha256(content).hexdigest() == args.sha256)
    if args.name.lower().endswith((".jpg", ".jpeg")):
        check(content.startswith(b"\xff\xd8") and content.endswith(b"\xff\xd9"))
    else:
        check(content[4:8] == b"ftyp")
    url = session.upload_url
    check(re.fullmatch(r"https://(?:p[0-9]+-)?(?:photosupload|uploadphotos)\.icloud\.com/?", url))
    host = urllib.parse.urlsplit(url).hostname
    jobs = session.state.setdefault("imports", {})
    job = jobs.get(group)
    if job is None:
        _, reserved = session.call("reserve", host, "/photosupload/createUploadUrl?dsid="+session.owner,
                                   dict(zoneName=args.zone, assets={group:len(content)}))
        target, path = signed(reserved["uploadUrls"][group])
        session.result["stage"] = "transfer"
        conn = session.connection(target)
        try:
            conn.request("POST", path, content, {"Host":target})
            response = conn.getresponse()
            check(response.status in (200, 201))
            raw = response.read(MAX+1)
            check(len(raw) <= MAX)
            receipt = json.loads(raw)["singleFile"]
            check(isinstance(receipt,dict) and receipt and receipt.get("size",len(content)) == len(content))
        finally:
            conn.close()
        job = jobs[group] = dict(digest=args.sha256, name=args.name, pending=True)
        session.save()
        status, reply = session.call("commit", host, "/photosupload/putAsset?dsid="+session.owner,
            dict(zoneName=args.zone, importGroup=group, localTimeZoneId="UTC",
                 files=[dict(fileName=args.name,lastModDate=info.st_mtime_ns//1000000,
                             timeZoneOffset=0,singleFileUploadRequest=receipt)]), allowed=(200,201,409))
        item, = reply
        check(item.get("response",{}).get("status",status) in (200,201,409))
        job.update(master=identifier(item["cplMaster"]),asset=identifier(item["cplAsset"]),pending=False)
        session.save()
    check(job["digest"] == args.sha256 and job["name"] == args.name and not job["pending"])
    master, asset = library.lookup(job["master"],job["asset"])
    check(master["recordType"] == "CPLMaster" and asset["recordType"] == "CPLAsset")
    check(field(asset,"masterRef")["recordName"] == job["master"])
    check(field(master,"resOriginalRes")["size"] == len(content))
    session.result.update(stage="readback",bytes=len(content),master=job["master"],asset=job["asset"])


def field(row, key, default=None):
    if key not in row["fields"]:
        return default
    return row["fields"][key]["value"]


def flag(row, key):
    value = field(row,key,0)
    check(type(value) is int and value in (0,1))
    return bool(value)


def version(row):
    tag = row["recordChangeTag"]
    check(isinstance(tag,str) and tag.isprintable() and 0 < len(tag) <= 256)
    return tag


class Library:
    def __init__(self, session):
        self.session = session
        self.zone = dict(zoneName=identifier(session.args.zone), zoneType="REGULAR_CUSTOM_ZONE")
        self.base = "/database/1/com.apple.photos.cloud/production/private/"
        self.scope = hashlib.sha256(json.dumps([session.owner,session.host,self.zone]).encode()).hexdigest()

    def post(self, endpoint, **params):
        _, data = self.session.call(endpoint,self.session.host,self.base+endpoint+"?dsid="+self.session.owner,params)
        check(not data.get("serverErrorCode"))
        return data

    def lookup(self,*names):
        rows = self.post("records/lookup",zoneID=self.zone,records=[dict(recordName=n) for n in names])["records"]
        check(len(rows)==len(names))
        result = {}
        for row in rows:
            check(row.get("zoneID",self.zone)==self.zone and not row.get("serverErrorCode") and not row.get("deleted"))
            result[row["recordName"]] = row
        return [result[n] for n in names]

    def delta(self, expected=None):
        state = self.session.state.setdefault("cursors",{})
        saved = state.get(self.scope,{})
        token = saved.get("token")
        seen = {token}
        changes = {}
        reset = False
        for _ in range(64):
            req = dict(zoneID=self.zone,reverse=False,desiredRecordTypes=["CPLAsset"],desiredKeys=["isExpunged"])
            if token is not None:
                req["syncToken"] = token
            page, = self.post("changes/zone",zones=[req],resultsLimit=200)["zones"]
            check(page["zoneID"] == self.zone)
            if page.get("serverErrorCode") == "CHANGE_TOKEN_EXPIRED" and not reset and token:
                reset, token, seen, changes = True, None, {None}, {}
                continue
            check(not page.get("serverErrorCode"))
            rows, more, nxt = page["records"], page["moreComing"], page["syncToken"]
            check(type(more) is bool and isinstance(nxt,str) and 0 < len(nxt) <= 4096)
            check(isinstance(rows,list) and len(rows)<=200)
            check(nxt not in seen or (not more and not rows and nxt==token))
            seen.add(nxt)
            token = nxt
            for row in rows:
                check(row.get("zoneID",self.zone)==self.zone and not row.get("serverErrorCode"))
                name = identifier(row["recordName"])
                removed = row.get("deleted") is True
                check(removed or row["recordType"]=="CPLAsset")
                changes[name] = removed or flag(row,"isExpunged")
            if not more:
                break
        else:
            raise ValueError()
        output = {k:None for k in changes}
        active = [k for k in changes if not changes[k]]
        for pos in range(0,len(active),100):
            for row in self.lookup(*active[pos:pos+100]):
                check(row["recordType"]=="CPLAsset")
                if not flag(row,"isExpunged"):
                    output[row["recordName"]] = dict(tag=version(row),favorite=flag(row,"isFavorite"),
                        trash=flag(row,"isDeleted"),hidden=flag(row,"isHidden"))
        if expected:
            name, tag, key, value = expected
            change = output[name]
            check(change and change["tag"] == tag and change[key] is value and not change["hidden"] and not change["trash"])
        state[self.scope] = {"token":token}
        self.session.save()
        self.session.result.update(stage="delta",reset=reset,changes=output)

    def update(self):
        args = self.session.args
        row, = self.lookup(args.record)
        check(row["recordType"]=="CPLAsset" and not flag(row,"isExpunged") and not flag(row,"isHidden"))
        tag = version(row)
        if args.operation == "favorite":
            check(tag==args.tag and not flag(row,"isDeleted") and not flag(row,"isFavorite"))
            key, value, test = "isFavorite",1,"favorite"
        else:
            check(field(row,"isDeleted")==1 and field(row,"isExpunged")==0 and field(row,"isHidden")==0)
            proof = hashlib.sha256(json.dumps(["restore",self.session.key,self.scope,args.record,tag]).encode()).hexdigest()
            if args.operation=="plan-restore":
                self.session.result.update(stage="plan",confirmation=proof)
                return
            check(args.confirmation==proof)
            key, value, test = "isDeleted",0,"trash"
        if self.scope not in self.session.state.get("cursors",{}):
            self.delta()
            self.session.result.pop("changes")
        change = dict(recordType="CPLAsset",recordName=args.record,recordChangeTag=tag,fields={key:{"value":value}})
        ack, = self.post("records/modify",zoneID=self.zone,atomic=True,
                         operations=[dict(operationType="update",record=change)])["records"]
        check(not ack.get("serverErrorCode") and ack["zoneID"]==self.zone and ack["recordName"]==args.record)
        check(ack["recordType"]=="CPLAsset" and version(ack)!=tag and field(ack,key)==value)
        self.delta((args.record,version(ack),test,bool(value)))

    def rename(self):
        args=self.session.args
        check(args.zone=="PrimarySync")
        label=read("Album name").strip()
        check(0<len(label.encode())<=256)
        row,=self.lookup(args.record)
        check(row["recordType"]=="CPLAlbum" and field(row,"albumType")==0 and not flag(row,"isDeleted"))
        encoded=b64(label.encode())
        if field(row,"albumNameEnc")!=encoded:
            check(version(row)==args.tag)
            change=dict(recordType="CPLAlbum",recordName=args.record,recordChangeTag=args.tag,
                        fields={"albumNameEnc":{"value":encoded}})
            ack,=self.post("records/modify",zoneID=self.zone,atomic=True,
                           operations=[dict(operationType="update",record=change)])["records"]
            check(ack["recordName"]==args.record and not ack.get("serverErrorCode") and version(ack)!=args.tag)
            saved,=self.lookup(args.record)
            check(version(saved)==version(ack) and field(saved,"albumNameEnc")==encoded)
        self.session.result.update(stage="rename")

    def catalog(self):
        entries = {}
        request = dict(zoneID=self.zone,reverse=False,desiredRecordTypes=["CPLAlbum","CPLContainerRelation","CPLPerson","CPLFaceCrop"],
                       desiredKeys=["albumNameEnc","isDeleted","containerId","itemId","personRef","mergeTargetRef","albumType"])
        seen = set()
        for _ in range(64):
            page, = self.post("changes/zone",zones=[request],resultsLimit=200)["zones"]
            check(page["zoneID"]==self.zone and not page.get("serverErrorCode") and len(page["records"])<=200)
            for row in page["records"]:
                check(row.get("zoneID",self.zone)==self.zone and not row.get("serverErrorCode"))
                key = identifier(row["recordName"])
                if row.get("deleted") or flag(row,"isDeleted"):
                    entries.pop(key,None)
                else:
                    check(row["recordType"] in request["desiredRecordTypes"])
                    entries[key]=row
            if page["moreComing"] is False:
                break
            nxt=page["syncToken"]
            check(page["moreComing"] is True and isinstance(nxt,str) and nxt and nxt not in seen)
            seen.add(nxt)
            request["syncToken"]=nxt
        else:
            raise ValueError()
        albums = {k:[] for k,v in entries.items() if v["recordType"]=="CPLAlbum" and field(v,"albumType")==0}
        people = {k:[] for k,v in entries.items() if v["recordType"]=="CPLPerson" and not field(v,"mergeTargetRef")}
        for key,row in entries.items():
            if row["recordType"]=="CPLContainerRelation" and field(row,"containerId") in albums:
                albums[field(row,"containerId")].append(identifier(field(row,"itemId")))
            if row["recordType"]=="CPLFaceCrop":
                owner = field(row,"personRef")["recordName"]
                if owner in people:
                    people[owner].append(key)
        self.session.result.update(stage="catalog",albums=albums,people=people)


def download(session, library):
    import stat
    args = session.args
    row, = library.lookup(args.record)
    check(row["recordType"]=="CPLMaster")
    session.result["stage"] = "download"
    name = args.output
    check(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,180}", name))
    assets = [(name,args.sha256,field(row,"resOriginalRes"))]
    if args.motion:
        assets.append((name+".mov",args.motion,field(row,"resOriginalVidComplRes")))
    check(all(re.fullmatch("[0-9a-f]{64}",d) and type(r["size"]) is int and 0<r["size"]<=2**34
              for _,d,r in assets))
    check(not os.stat(".").st_mode & 0o022)
    ready = []
    for output,expected,res in assets:
        check(not os.path.lexists(output))
        size = res["size"]
        key = json.dumps([library.scope,args.record,output,expected])
        temp = ".direct-"+hashlib.sha256(key.encode()).hexdigest()+".part"
        host,path = signed(res["downloadURL"])
        with os.fdopen(os.open(temp,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600),"r+b") as f:
            meta = os.fstat(f.fileno())
            check(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and meta.st_uid==os.getuid() and not meta.st_mode & 0o077)
            offset = meta.st_size
            check(offset<=size)
            digest = hashlib.sha256()
            while chunk := f.read(65536):
                digest.update(chunk)
            if offset<size:
                conn = session.connection(host)
                try:
                    headers = {"Host":host}
                    if offset:
                        headers["Range"]="bytes="+str(offset)+"-"
                    conn.request("GET",path,headers=headers)
                    response = conn.getresponse()
                    check(response.status==(206 if offset else 200) and response.length==size-offset)
                    if offset:
                        check(response.getheader("Content-Range")==f"bytes {offset}-{size-1}/{size}")
                    while chunk := response.read(65536):
                        f.write(chunk)
                        digest.update(chunk)
                    f.flush()
                    os.fsync(f.fileno())
                    check(f.tell()==size)
                finally:
                    conn.close()
            if digest.hexdigest()!=expected:
                os.unlink(temp)
                raise ValueError()
            ready.append((temp,output))
    published=[]
    try:
        for temp,output in ready:
            os.link(temp,output,follow_symlinks=False)
            published.append(output)
    except BaseException:
        for dest in published:
            os.unlink(dest)
        raise
    for temp,_ in ready:
        os.unlink(temp)
    session.result["bytes"]=sum(r["size"] for _,_,r in assets)


def media(session):
    library = Library(session)
    args = session.args
    if args.operation == "delta":
        return library.delta()
    if args.operation == "catalog":
        return library.catalog()
    identifier(args.record)
    if args.operation=="rename-album":
        return library.rename()
    if args.operation == "upload":
        return upload(session,library)
    if args.operation == "download":
        return download(session,library)
    return library.update()


def main():
    parser = argparse.ArgumentParser(prog="ferrylight-cloud direct", allow_abbrev=False, add_help=False)
    parser.error = lambda message: check(False)
    parser.add_argument("--local-ca")
    parser.add_argument("--port", type=int)
    parser.add_argument("profile")
    ops = parser.add_subparsers(dest="operation", required=True)
    for action in ("login", "restore", "renew", "account", "logout", "download", "favorite", "upload", "delta", "catalog", "plan-restore", "restore-asset", "rename-album"):
        op = ops.add_parser(action, add_help=False, allow_abbrev=False)
        op.error = parser.error
        if action == "account":
            op.add_argument("--shared",nargs=2)
        if action == "login":
            selection = op.add_mutually_exclusive_group()
            selection.add_argument("--sms", type=int, choices=range(1, 1000))
            selection.add_argument("--resend", action="store_true")
        if action in ("delta","catalog"):
            op.add_argument("zone")
        if action in ("favorite", "download", "upload","plan-restore","restore-asset","rename-album"):
            op.add_argument("zone")
            op.add_argument("record")
            if action in ("favorite","rename-album"):
                op.add_argument("tag")
            elif action=="restore-asset":
                op.add_argument("confirmation")
            elif action in ("download","upload"):
                if action=="download":
                    op.add_argument("--motion")
                op.add_argument("output" if action == "download" else "name")
                op.add_argument("sha256")
    result = {"stage": "setup", "authenticated": False, "codeAccepted": False}
    status = 1
    try:
        args = parser.parse_args(sys.argv[2:])
        session = Session(args)
        result = session.result
        session.run()
        status = 0
    except (KeyboardInterrupt, EOFError):
        status = 130
    except Exception:
        pass
    print(json.dumps(dict(result, ok=status == 0)))
    return status


if __name__ == "__main__":
    sys.exit(main())
