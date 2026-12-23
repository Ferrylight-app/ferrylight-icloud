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


def dependencies(folder, lock):
    for line in lock.splitlines():
        spec, digest = line.split(" --hash=sha256:")
        name, version = spec.split("==")
        wheel, = Path(folder).glob(f"{name}-{version}-*.whl")
        check(not wheel.is_symlink() and hashlib.sha256(wheel.read_bytes()).hexdigest() == digest)
        sys.path.append(str(wheel))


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


class Password:
    def __init__(self):
        self.digest = hashlib.sha256(read("Password").encode())

    def encode(self):
        material = self.digest.hexdigest().encode() if self.hex else self.digest.digest()
        return hashlib.pbkdf2_hmac("sha256", material, self.salt, self.rounds, 32)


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
            conn.request(method, path, None if method == "GET" else json.dumps(body).encode(), headers)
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
            check(isinstance(value, dict) and not value.get("serviceErrors") and not value.get("errorCode"))
            return ans.status, value
        finally:
            conn.close()

    def signin(self):
        import srp
        self.result["stage"] = "credentials"
        user = read("Apple ID")
        if self.args.local_ca:
            check(user.endswith("@example.invalid"))
        password = Password()
        srp.rfc5054_enable()
        srp.no_username_in_x()
        client = srp.User(user, password, hash_alg=srp.SHA256, ng_type=srp.NG_2048)
        _, a = client.start_authentication()
        _, reply = self.call("init", AUTH, "/signin/init",
                             {"accountName": user, "a": b64(a), "protocols": ["s2k", "s2k_fo"]})
        check(reply["protocol"] in ("s2k", "s2k_fo"))
        password.hex = reply["protocol"] == "s2k_fo"
        password.rounds = reply["iteration"]
        password.salt = base64.b64decode(reply["salt"], validate=True)
        b = base64.b64decode(reply["b"], validate=True)
        check(type(password.rounds) is int and 1 <= password.rounds <= 1000000)
        check(1 <= len(password.salt) <= 128 and 1 <= len(b) <= 256)
        proof = client.process_challenge(password.salt, b)
        status, _ = self.call("complete", AUTH, "/signin/complete?isRememberMeEnabled=true",
                              {"accountName": user, "m1": b64(proof), "m2": b64(client.H_AMK),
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
            _, reply = self.call("quota", SETUP, "/getStorageUsage")
            quota = reply["storageUsageInfo"]
            total, used = quota["totalStorageInBytes"], quota["usedStorageInBytes"]
            check(type(total) is type(used) is int and 0 <= used <= total <= 2**63-1)
            self.result.update(total=total, used=used)
        elif action in ("download", "favorite", "upload"):
            media(self)


def upload(session, base, zone):
    """Create-only JPEG transfer. Never retry an ambiguous create."""
    import stat
    args = session.args
    session.result["stage"] = "source"
    check(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,160}\.(?:jpg|jpeg)", args.name, re.I))
    with os.fdopen(os.open(args.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 16*MAX)
        content = f.read(info.st_size+1)
    check(len(content) == info.st_size and hashlib.sha256(content).hexdigest() == args.sha256)
    check(content.startswith(b"\xff\xd8") and content.endswith(b"\xff\xd9"))
    asset = args.record
    master = str(uuid.uuid5(uuid.NAMESPACE_URL, "ferrylight-master/" + asset)).upper()
    query = "?dsid=" + session.owner
    _, reserved = session.call("reserve", session.host, base+"assets/upload"+query,
        dict(zoneID=zone, tokens=[dict(recordName=master, recordType="CPLMaster", fieldName="resOriginalRes")]))
    slot, = reserved["tokens"]
    check(slot["recordName"] == master and slot["fieldName"] == "resOriginalRes")
    url = urllib.parse.urlsplit(slot["url"])
    check(url.scheme == "https" and re.fullmatch(r"[a-z0-9-]+\.icloud-content\.com",url.netloc))
    boundary = uuid.uuid4().hex
    start = ('--'+boundary+'\r\nContent-Disposition: form-data; name="files"; filename="image.jpg"\r\n'
             'Content-Type: image/jpeg\r\n\r\n').encode()
    body = start + content + ("\r\n--"+boundary+"--\r\n").encode()
    session.result["stage"] = "transfer"
    conn = session.connection(url.hostname)
    try:
        conn.request("POST", urllib.parse.urlunsplit(("", "", url.path, url.query, "")), body,
                     {"Host":url.netloc, "Content-Type":"multipart/form-data; boundary="+boundary})
        response = conn.getresponse()
        check(response.status == 200)
        raw = response.read(MAX+1)
        check(len(raw) <= MAX)
        resource = json.loads(raw)["singleFile"]
        check(resource["size"] == len(content) and resource["receipt"] and resource["fileChecksum"])
    finally:
        conn.close()
    fields = {"resOriginalRes":{"type":"ASSET","value":resource},
              "filenameEnc":{"type":"BYTES","value":b64(args.name.encode())},
              "resOriginalFileType":{"type":"STRING","value":"public.jpeg"}}
    reference = {"type":"REFERENCE","value":{"recordName":master,"action":"NONE"}}
    rows = [dict(recordName=master,recordType="CPLMaster",fields=fields),
            dict(recordName=asset,recordType="CPLAsset",fields={"masterRef":reference})]
    _, ack = session.call("commit", session.host, base+"records/modify"+query,
        dict(zoneID=zone,atomic=True,operations=[dict(operationType="create", record=r) for r in rows]))
    for step in ("commit","readback"):
        if step == "readback":
            _, ack = session.call(step,session.host,base+"records/lookup"+query,
                                   dict(zoneID=zone,records=[dict(recordName=k) for k in (master,asset)]))
        records = {r["recordName"]:r for r in ack["records"]}
        check(len(ack["records"]) == 2 and set(records) == {master,asset})
        for row in rows:
            item = records[row["recordName"]]
            check(item["recordType"] == row["recordType"] and item["zoneID"]["zoneName"] == args.zone)
            check(item["recordChangeTag"] and not item.get("deleted") and not item.get("serverErrorCode"))
    check(records[asset]["fields"]["masterRef"]["value"]["recordName"] == master)
    result = records[master]["fields"]["resOriginalRes"]["value"]
    check(result["size"] == len(content) and result["fileChecksum"] == resource["fileChecksum"])
    session.result["bytes"] = len(content)


def media(session):
    args = session.args
    zone = {"zoneName": args.zone}
    base = "/database/1/com.apple.photos.cloud/production/private/"
    check(all(re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", token) for token in (args.zone, args.record)))

    if args.operation == "upload":
        return upload(session, base, zone)

    def request(endpoint, **fields):
        _, data = session.call(endpoint, session.host, base + endpoint + "?dsid=" + session.owner,
                               dict(fields, zoneID=zone))
        row, = data["records"]
        check(row["recordName"] == args.record and row["zoneID"]["zoneName"] == args.zone)
        check(not row.get("deleted") and not row.get("serverErrorCode"))
        return row

    def lookup():
        return request("records/lookup", records=[{"recordName": args.record}])

    row = lookup()
    if args.operation == "favorite":
        check(row["recordType"] == "CPLAsset" and args.tag and row["recordChangeTag"] == args.tag)
        check(all(not row["fields"].get(k, {}).get("value") for k in ("isDeleted", "isHidden")))
        change = dict(recordType="CPLAsset", recordName=args.record, recordChangeTag=args.tag,
                      fields={"isFavorite": {"type": "INT64", "value": 1}})
        ack = request("records/modify", atomic=True, operations=[dict(operationType="update", record=change)])
        check(ack["recordChangeTag"] != args.tag)
        latest = lookup()
        check(latest["recordChangeTag"] == ack["recordChangeTag"] and latest["fields"]["isFavorite"]["value"] == 1)
        return
    check(row["recordType"] == "CPLMaster")
    resource = row["fields"]["resOriginalRes"]["value"]
    url = urllib.parse.urlsplit(resource["downloadURL"])
    check(url.scheme == "https" and re.fullmatch(r"[a-z0-9-]+\.(?:icloud-content|icloud)\.com", url.netloc))
    size = resource["size"]
    check(type(size) is int and 0 < size <= 2**34 and re.fullmatch("[0-9a-f]{64}", args.sha256))
    session.result["stage"] = "download"
    name = args.output
    check(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,180}", name))
    temp = ".direct-" + uuid.uuid4().hex
    conn = session.connection(url.hostname)
    with os.fdopen(os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
        try:
            conn.request("GET", urllib.parse.urlunsplit(("", "", url.path, url.query, "")), headers={"Host": url.netloc})
            response = conn.getresponse()
            check(response.status == 200 and response.length == size)
            digest = hashlib.sha256()
            while chunk := response.read(65536):
                file.write(chunk)
                digest.update(chunk)
            check(file.tell() == size and digest.hexdigest() == args.sha256)
            file.flush()
            os.fsync(file.fileno())
            os.link(temp, name)
            session.result["bytes"] = size
        finally:
            os.unlink(temp)
            conn.close()


def main():
    parser = argparse.ArgumentParser(prog="ferrylight-cloud direct", allow_abbrev=False, add_help=False)
    parser.error = lambda message: check(False)
    parser.add_argument("--local-ca")
    parser.add_argument("--port", type=int)
    parser.add_argument("profile")
    ops = parser.add_subparsers(dest="operation", required=True)
    for action in ("login", "restore", "renew", "account", "logout", "download", "favorite", "upload"):
        op = ops.add_parser(action, add_help=False, allow_abbrev=False)
        op.error = parser.error
        if action == "login":
            selection = op.add_mutually_exclusive_group()
            selection.add_argument("--sms", type=int, choices=range(1, 1000))
            selection.add_argument("--resend", action="store_true")
        if action in ("favorite", "download", "upload"):
            op.add_argument("zone")
            op.add_argument("record")
            if action == "favorite":
                op.add_argument("tag")
            else:
                op.add_argument("output" if action == "download" else "name")
                op.add_argument("sha256")
    result = {"stage": "setup", "authenticated": False, "codeAccepted": False}
    status = 1
    try:
        args = parser.parse_args(sys.argv[3:])
        if args.operation == "login":
            dependencies(*sys.argv[1:3])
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
