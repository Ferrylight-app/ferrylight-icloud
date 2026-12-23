"""Noninteractive localhost fixture adapter. Requires the installed Rust client and a disposable vault."""
import argparse
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import locale
import os
from pathlib import Path
import re
import secrets
import signal
import smtplib
import ssl
import stat
import subprocess
import sys
import time


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments\n")


def parse():
    parser = Arguments(allow_abbrev=False)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--test-ca", required=True)
    parser.add_argument("-u", "--username", required=True, choices=["fixture-login"])
    parser.add_argument("--auth-only", required=True, action="store_true")
    parser.add_argument("--domain", choices=["com","cn"], default="com")
    parser.add_argument("--log-level", choices=["debug","info","error"], default="debug")
    parser.add_argument("--use-os-locale", action="store_true")
    parser.add_argument("--adp-web-access", action="store_true")
    parser.add_argument("--password-provider", choices=["console","webui"], default="console")
    parser.add_argument("--mfa-provider", choices=["console","webui"], default="console")
    parser.add_argument("--mfa-no-auto-push", action="store_true")
    parser.add_argument("--webui-host", choices=["127.0.0.1"], default="127.0.0.1")
    parser.add_argument("--webui-api", action="store_true")
    parser.add_argument("--smtp-host", choices=["127.0.0.1"])
    parser.add_argument("--smtp-port", type=int)
    parser.add_argument("--smtp-username",choices=["fixture@example.invalid"])
    parser.add_argument("--smtp-password",choices=["-"],help="Read synthetic SMTP field from stdin")
    parser.add_argument("--smtp-no-tls", action="store_true")
    parser.add_argument("--notification-email")
    parser.add_argument("--notification-email-from")
    parser.add_argument("--notification-script", type=Path)
    a = parser.parse_args()
    a.web = "webui" in (a.password_provider,a.mfa_provider)
    if a.mfa_no_auto_push and a.mfa_provider=="webui" or a.webui_api and not a.web:
        parser.error("")
    if bool(a.smtp_username)!=bool(a.smtp_password) or a.smtp_no_tls and a.smtp_password:
        parser.error("")
    if any(v is not None for v in (a.smtp_username,a.notification_email, a.notification_email_from, a.smtp_host, a.smtp_port)) or a.smtp_no_tls:
        if not (a.smtp_host and a.smtp_port and 1024 <= a.smtp_port <= 65535 and a.notification_email):
            parser.error("")
        for addr in [a.notification_email,a.notification_email_from or a.notification_email]:
            if not re.fullmatch(r"[a-z0-9._+-]{1,48}@example\.invalid",addr):
                parser.error("")
    if a.notification_script and not a.notification_script.is_absolute():
        parser.error("")
    if a.use_os_locale:
        try:
            locale.setlocale(locale.LC_ALL,"")
        except locale.Error:
            print("Default locale",file=sys.stderr)
    return a


def approval(a):
    # This UI never requests or returns credentials. A short-lived token is local to this run.
    token=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def setup(self):
            self.request.settimeout(1)
            super().setup()

        def respond(self,status,body=b"",kind="text/plain"):
            self.send_response_only(status)
            self.send_header("Content-Type",kind)
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Security-Policy","default-src 'none'; form-action 'self'; frame-ancestors 'none'")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get_all("Host")!=[host]:
                return self.respond(403)
            if a.webui_api and self.path=="/status":
                return self.respond(200,b'{"status":"waiting"}',"application/json")
            if self.path!="/":
                return self.respond(404)
            self.respond(200,('<!doctype html><title>Offline fixture</title><form method="post">'
                        '<button name="approve" value="'+token+'">Run synthetic check</button>'
                        '<button name="cancel" value="'+token+'">Cancel</button></form>').encode(),"text/html")

        def do_POST(self):
            if (self.path!="/" or self.headers.get_all("Host")!=[host] or
                    self.headers.get_all("Origin")!=["http://"+host] or self.headers.get("Transfer-Encoding") or
                    self.headers.get_all("Content-Type")!=["application/x-www-form-urlencoded"] or
                    self.headers.get_all("Content-Length") not in ([str(len(token)+8)],[str(len(token)+7)])):
                return self.respond(403)
            body=self.rfile.read(int(self.headers["Content-Length"]))
            for action in ("approve","cancel"):
                if secrets.compare_digest(body,(action+"="+token).encode()):
                    self.server.decision=action
                    return self.respond(200,b"Complete")
            self.respond(403)

    with HTTPServer((a.webui_host,0),Handler) as server:
        server.handle_error=lambda *_: None
        server.decision=None
        host=f"127.0.0.1:{server.server_port}"
        print("http://"+host,flush=True)
        end=time.monotonic()+30
        for _ in range(32):
            server.timeout=max(0,end-time.monotonic())
            if not server.timeout or server.decision:
                break
            server.handle_request()
        return server.decision=="approve"


def hook(path):
    fd=os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        m=os.fstat(fd)
        if not stat.S_ISREG(m.st_mode) or m.st_uid!=os.geteuid() or m.st_mode & 0o077 or m.st_nlink!=1:
            raise ValueError()
        with subprocess.Popen([f"/proc/self/fd/{fd}"],pass_fds=(fd,),start_new_session=True,
                              cwd="/",env={"PATH":"/usr/bin:/bin"},stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as child:
            try:
                if child.wait(timeout=2):
                    raise ValueError()
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL)
                raise
    finally:
        os.close(fd)


def notify(a,mail_secret):
    if a.notification_script:
        hook(a.notification_script)
    if a.notification_email:
        msg=EmailMessage()
        msg["From"]=a.notification_email_from or a.notification_email
        msg["To"]=a.notification_email
        msg["Subject"]="Synthetic second factor expired"
        msg.set_content("The local test requires a new sign-in.")
        with smtplib.SMTP(a.smtp_host,a.smtp_port,local_hostname="localhost",timeout=3) as client:
            if not a.smtp_no_tls:
                context = ssl.create_default_context(cafile=a.test_ca)
                context.minimum_version = ssl.TLSVersion.TLSv1_3
                client.starttls(context=context)
            if a.smtp_username:
                client.login(a.smtp_username,mail_secret)
            client.send_message(msg)


def run():
    a=parse()
    if os.environ.get("FERRYLIGHT_TEST_VAULT")!="disposable":
        return 2
    raw=sys.stdin.buffer.read(4097)
    if len(raw)>4096:
        return 2
    data=json.loads(raw)
    if not isinstance(data,dict):
        return 2
    mail_secret=None
    if a.smtp_password:
        mail_secret=data.pop("smtp_fixture",None)
        if not isinstance(mail_secret,str) or not re.fullmatch("[0-9a-f]{32}",mail_secret):
            return 2
    if set(data)!={"port","proof","channel"} or data["channel"] not in ("device","sms"):
        return 2
    if a.mfa_no_auto_push and data["channel"]=="device":
        return 2
    if a.web and not approval(a):
        return 130
    data.update(region=a.domain,approve=a.adp_web_access,
                trust=True,resend=False,code="fixture-code")
    cmd=[str(a.client.resolve(strict=True)),"session","login","-u",a.username,"--test-ca",a.test_ca]
    p=subprocess.run(cmd,input=json.dumps(data).encode(),timeout=30,capture_output=True)
    if p.returncode and p.stderr.strip()==b"Expired":
        notify(a,mail_secret)
    if a.log_level!="error" or p.returncode:
        print("Session unavailable" if p.returncode else "Session active",file=sys.stderr)
    return p.returncode


if __name__=="__main__":
    try:
        sys.exit(run())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception:
        sys.exit("Automation failed")
