"""Noninteractive localhost fixture adapter. Requires the installed Rust client and a disposable vault."""
import argparse
import fcntl
import hashlib
import threading
import contextlib
from datetime import datetime, timezone
from email.utils import format_datetime
import math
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


PROVIDERS=("console","keyring","parameter","webui")


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        if message.startswith("argument --password-provider: invalid choice:"):
            public=("true","false","yes","no","on","off","0","1",
                    "valid","invalid","good","bad","unknown","none")
            prefix="argument --password-provider: invalid choice: "
            word=next((v for v in public if message.startswith(prefix+repr(v)+" ")),"<redacted>")
            print(prefix+repr(word)+" (choose from "
                  +", ".join(map(repr, PROVIDERS))+")")
            self.exit(2)
        self.exit(2, "Invalid arguments\n")


def parse():
    parser = Arguments(allow_abbrev=False)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--test-ca", required=True)
    parser.add_argument("-u", "--username", required=True, action="append", choices=["fixture-login","alice","bob"])
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--auth-only",action="store_true")
    mode.add_argument("-d","--directory",action="append")
    parser.add_argument("--watch-with-interval",type=int,default=0)
    parser.add_argument("--no-progress-bar",action="store_true")
    parser.add_argument("--cookie-directory",action="append",type=Path)
    parser.add_argument("-p","--password",choices=["-"],help="Read synthetic proof from stdin only")
    parser.add_argument("--domain", choices=["com","cn"], default="com")
    parser.add_argument("--log-level", choices=["debug","info","error"], default="debug")
    parser.add_argument("--use-os-locale", action="store_true")
    parser.add_argument("--adp-web-access", action="store_true")
    parser.add_argument("--password-provider", choices=PROVIDERS, action="append")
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
    # Report a bounded, parsed duration only. Arbitrary rejected strings
    # (including values attached to switches) stay out of both streams.
    if -86400<=a.watch_with_interval<0:
        print(f"argument --watch-with-interval: {a.watch_with_interval} is negative")
        parser.exit(2)
    a.providers=a.password_provider or (["keyring"] if a.directory else ["parameter"] if a.password else ["console"])
    if (len(set(a.providers))!=len(a.providers) or ("parameter" in a.providers)!=bool(a.password)
            or not 0<=a.watch_with_interval<=86400 or a.watch_with_interval and a.auth_only
            or a.auth_only and set(a.username)!={"fixture-login"} or a.directory and a.providers!=["keyring"]):
        parser.error("")
    count=len(a.username)
    if (count>8 or a.directory and len(a.directory)!=count
            or a.cookie_directory and len(a.cookie_directory)!=count
            or count>1 and a.auth_only and not a.cookie_directory):
        parser.error("")
    roots=[Path(d) for d in (a.directory or [])]+(a.cookie_directory or [])
    if count>1:
        for i,d in enumerate(roots):
            if (not d.is_absolute() or d.resolve()!=d or d in roots[:i]
                    or any(d in x.parents or x in d.parents for x in roots[:i])):
                parser.error("")
    if a.notification_email is None:
        a.notification_email=a.smtp_username
    a.profiles=[argparse.Namespace(**dict(vars(a),username=user,
                   directory=a.directory[i] if a.directory else None,
                   cookie_directory=a.cookie_directory[i] if a.cookie_directory else None))
                for i,user in enumerate(a.username)]
    a.web = "webui" in a.providers or a.mfa_provider=="webui" or bool(a.directory)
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


# Adapted from the MIT-licensed icloudpd acknowledgement templates.
# See clients/icloudpd-LICENSE.md. This adapter accepts only synthetic
# approval, never a password or an MFA code from the browser.
def acknowledgement(action,profile,accepted):
    import html
    name=html.escape(profile,quote=True)
    if not accepted:
        kind="password" if action=="/password" else "Two-Factor Code"
        return ("<div>\n"
                "    <fieldset>\n"
                f"        <legend>Authentication - {name}</legend>\n"
                f"        <label class=\"form-label\">Wrong {kind} for {name}</label>\n"
                "    </fieldset>\n"
                "</div>").encode()
    kind="Password" if action=="/password" else "Code"
    body=("<div id=\"zone\">\n"
                "    <div class=\"col-12\">\n"
                f"        <label for=\"smt\" class=\"form-label\">{kind} submitted and being checked for {name}</label>\n"
                "    </div>\n"
                "    <div class=\"col-12\">\n"
                "        <button id=\"smt\" hx-get=\"/status\" hx-trigger=\"load delay:5s\" hx-target=\"#zone\" class=\"btn btn-primary\">Refresh</button>\n"
                "    </div>\n"
                "</div>")
    return (body if action=="/password" else body+" ").encode()


def approval(a,feed=None):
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
                return self.respond(200,json.dumps(feed.snapshot if feed else {"status":"waiting"},
                                                   separators=(",",":")).encode(),"application/json")
            if a.webui_api and feed and self.path=="/api/status":
                return self.respond(200,json.dumps(feed.status()).encode(),"application/json")
            if a.webui_api and feed and self.path.split("?",1)[0]=="/api/activity":
                # A catalog refresh never downloads media.
                return self.respond(200,b'{"total":0,"files":[]}',"application/json")
            if self.path!="/":
                return self.respond(404,b"Not found" if self.path.split("?",1)[0] in ("/api/status","/api/activity") else b"")
            if feed:
                state=feed.snapshot
                details="".join("<li>Profile "+str(i+1)+" "+item["status"]+" "+str(item["cycles"])+"</li>"
                                for i,item in enumerate(state.get("profiles",[])))
                return self.respond(200,('<!doctype html><title>Offline sync</title><p>'+
                        state["status"]+' '+str(state["cycles"])+'</p><ol>'+details+'</ol><form method="post">'+
                        '<button name="resume" value="'+token+'">Resume</button>'
                        '<button name="cancel" value="'+token+'">Stop</button></form>').encode(),"text/html")
            if getattr(a,"password_provider",None)=="console":
                return self.respond(200,('<!doctype html><title>Ferrylight</title>'
                    '<p>Reauthenticate one existing profile. Enter credentials only in the terminal.</p>'
                    '<form method="post"><button name="approve" value="'+token+'">Continue</button>'
                    '<button name="cancel" value="'+token+'">Cancel</button></form>').encode(),"text/html")
            self.respond(200,('<!doctype html><title>Offline fixture</title><form method="post">'
                        '<button name="approve" value="'+token+'">Run synthetic check</button>'
                        '<button name="cancel" value="'+token+'">Cancel</button></form>').encode(),"text/html")

        def do_POST(self):
            approval_path="/code" if a.mfa_provider=="webui" else "/password"
            paths=("/","/resume","/cancel") if feed else ("/",approval_path)
            if getattr(a,"password_provider",None)=="console":
                paths=("/",)
            if (self.path not in paths or self.headers.get_all("Host")!=[host] or
                    self.headers.get_all("Origin")!=["http://"+host] or self.headers.get("Transfer-Encoding") or
                    self.headers.get_all("Content-Type")!=["application/x-www-form-urlencoded"] or
                    self.headers.get_all("Content-Length") not in (["0"],[str(len(token)+8)],[str(len(token)+7)])):
                return self.respond(403)
            tokens=self.headers.get_all("X-CSRF-Token")
            if tokens is not None:
                if (not feed or not a.webui_api or self.path not in ("/resume","/cancel")
                        or self.headers["Content-Length"]!="0" or len(tokens)!=1
                        or not tokens[0].isascii() or not secrets.compare_digest(tokens[0],token)):
                    return self.respond(403)
                return self.control(self.path[1:])
            if self.headers["Content-Length"]=="0":
                if self.path==approval_path and not feed:
                    return self.respond(400,acknowledgement(self.path,a.username,False),"text/html")
                return self.respond(403)
            body=self.rfile.read(int(self.headers["Content-Length"]))
            for action in (("resume","cancel") if feed else ("approve","cancel")):
                route=approval_path if action=="approve" else "/"+action
                if self.path not in ("/",route) or not feed and action=="cancel" and self.path!="/":
                    continue
                if secrets.compare_digest(body,(action+"="+token).encode()):
                    if feed:
                        return self.control(action)
                    self.server.decision=action
                    if self.path==approval_path:
                        return self.respond(200,acknowledgement(self.path,a.username,True),"text/html")
                    return self.respond(200,b"Complete")
            self.respond(403)

        def control(self,action):
            if action=="cancel":
                feed.stop.set()
            feed.resume.set()
            return self.respond(200,b"Ok")

    # Quiet mode has a documented rendezvous port, as in the downloader.
    # Fail on a collision rather than connecting to another process.
    quiet=getattr(a,"log_level",None)=="error"
    with HTTPServer((a.webui_host,8080 if quiet else 0),Handler) as server:
        server.handle_error=lambda *_: None
        server.decision=None
        host=f"{a.webui_host}:{server.server_port}"
        if not quiet and getattr(a,"print_webui_url",True):
            print("http://"+host,flush=True)
        if feed:
            server.timeout=.2
            feed.ready.set()
            while not feed.stop.is_set():
                server.handle_request()
            return False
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
                return child.wait(timeout=2)==0
            except (subprocess.TimeoutExpired,KeyboardInterrupt):
                os.killpg(child.pid,signal.SIGKILL)
                raise
    finally:
        os.close(fd)


def notify(a,mail_secret):
    # A failing channel must not suppress the other notification or cause
    # a retry of an already delivered message.
    failed=False
    if a.notification_script:
        try:
            if not hook(a.notification_script):
                failed=True
                if not a.notification_email and getattr(a,"auth_only",False):
                    # A completed hook cannot replace the primary authentication
                    # error. Timeouts and unsafe hooks still fail separately.
                    a.hook_failed=True
        except (OSError,ValueError,subprocess.TimeoutExpired):
            failed=True
    if a.notification_email:
        sender=a.notification_email_from or (
            f"iCloud Photos Downloader <{a.smtp_username}>" if a.smtp_username else a.notification_email)
        date=format_datetime(datetime.now(timezone.utc))
        msg=(f"From: {sender}\nTo: {a.notification_email}\n"
             f"Subject: icloud_photos_downloader: Two step authentication has expired\nDate: {date}\n\n"
             f"Hello,\n\n{a.username}'s two-step authentication has expired for the icloud_photos_downloader script.\n"
             "Please log in to your server and run the script manually to update two-step authentication.")
        if getattr(a,"direct_notice",False):
            msg=(f"From: {sender}\nTo: {a.notification_email}\nSubject: Ferrylight session expired\n"
                 f"Date: {date}\n\n{a.username} requires sign-in.")
        # Retry only an explicit temporary rejection before acceptance.
        # Disconnects (including after DATA) leave delivery ambiguous.
        for attempt in range(2):
            try:
                with smtplib.SMTP(a.smtp_host,a.smtp_port,local_hostname="localhost",timeout=3) as client:
                    if not a.smtp_no_tls:
                        context = ssl.create_default_context(cafile=a.test_ca)
                        context.minimum_version = ssl.TLSVersion.TLSv1_3
                        client.starttls(context=context)
                    if a.smtp_username:
                        client.login(a.smtp_username,mail_secret)
                    try:
                        client.sendmail(sender,a.notification_email,msg)
                    except smtplib.SMTPDataError as failure:
                        if not (getattr(a,"smtp_retry",False) and attempt==0 and 400<=failure.smtp_code<500):
                            raise
                    else:
                        break
            except (OSError,ValueError):
                failed=True
                break
            time.sleep(1)
    return not failed


class Feed:
    def __init__(self):
        self.stop=threading.Event()
        self.ready=threading.Event()
        self.resume=threading.Event()
        self.deadline=0
        self.counts=(0,0)
        self.snapshot={"status":"starting","cycles":0}


    def status(self):
        waiting=max(0,math.ceil(self.deadline-time.monotonic()))
        running=self.snapshot["status"]=="reading"
        count,current=self.counts
        return dict(state="syncing" if running else "waiting" if waiting else "idle",
                    status="no_input_needed",error=None,downloaded_total=0,
                    progress=dict(photos_count=count,photos_counter=current,
                                  photos_percent=round(100/count*current) if count else 0,
                                  last_message="",waiting_seconds=waiting))


def sync_once(cmd,env,feed):
    stop=feed.stop
    env=dict(env,FL_CATALOG_PROGRESS="1")
    with subprocess.Popen(cmd,env=env,stdin=subprocess.DEVNULL,stderr=subprocess.PIPE,
                          stdout=subprocess.DEVNULL,start_new_session=True) as child:
        end=time.monotonic()+60
        try:
            while not stop.is_set() and time.monotonic()<end:
                try:
                    _,errors=child.communicate(timeout=.1)
                    if not child.returncode:
                        if not re.fullmatch(rb"catalog [0-9]{1,10}\n",errors):
                            return "failed"
                        total=int(errors.split()[1])
                        feed.counts=(total,total)
                        return "idle"
                    return {b"Expired":"expired",b"Retry":"retry"}.get(errors.strip(),"failed")
                except subprocess.TimeoutExpired:
                    continue
            return "failed"
        finally:
            if child.poll() is None:
                os.killpg(child.pid,signal.SIGKILL)
                child.wait()


def diagnostic(a,message):
    if a.webui_api:
        # stdout carries the control URL.
        print(message,file=sys.stderr,flush=True)
    else:
        print(time.strftime("%Y-%m-%d %H:%M:%S"),"ERROR   ",message,flush=True)


def watch(a, jobs, mail_secret):
    feed=Feed()
    worker=None
    states=[dict(status="starting",cycles=0) for _ in jobs]
    def progress(i,status):
        cycles=states[i]["cycles"]+int(status=="idle")
        states[i]=dict(status=status,cycles=cycles)
        feed.snapshot=dict(states[i],profiles=states.copy())
        # Disabling progress must not hide a failed refresh. Never print
        # arbitrary account identifiers, server responses or request details.
        if status=="retry":
            diagnostic(a,"unavailable")
            if a.watch_with_interval:
                aliases={"alice":"alice","bob":"bob","fixture-login":"fixture-login"}
                alias=aliases.get(jobs[i][0].username,"<redacted>")
                diagnostic(a,f"Error processing user {alias}, continuing with next user...")
        if not a.no_progress_bar and a.log_level!="error":
            print(status,cycles,file=sys.stderr,flush=True)
    try:
        if a.webui_api:
            worker=threading.Thread(target=approval,args=(a,feed),daemon=True)
            worker.start()
            if not feed.ready.wait(3):
                return 1
        while not feed.stop.is_set():
            for i,(profile,env,cmd) in enumerate(jobs):
                if states[i]["status"] in ("expired","failed"):
                    continue
                feed.counts=(0,0)
                progress(i,"reading")
                status=sync_once([*cmd,"--cache",profile.directory,"--refresh"],env,feed)
                if feed.stop.is_set():
                    return 130
                progress(i,status)
                if status=="expired":
                    if not notify(profile,mail_secret):
                        progress(i,"failed")
            if not a.watch_with_interval:
                return int(any(s["status"]!="idle" for s in states))
            if all(s["status"] in ("expired","failed") for s in states):
                return 1
            feed.deadline=time.monotonic()+a.watch_with_interval
            feed.resume.wait(a.watch_with_interval)
            feed.deadline=0
            feed.resume.clear()
        return 130
    finally:
        feed.stop.set()
        if worker:
            worker.join(timeout=2)


@contextlib.contextmanager
def profile_lock(a):
    env=os.environ.copy()
    env.pop("FERRYLIGHT_TEST_NAMESPACE",None)
    if not a.cookie_directory:
        yield env
        return
    # Keep state in the OS vault. Use only a private directory as the caller's profile lease.
    path=a.cookie_directory
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError()
    fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if st.st_uid!=os.geteuid() or st.st_mode & 0o077:
            raise ValueError()
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.auth_only:
            name=".direct-namespace" if hasattr(a,"local_ca") else ".fixture-namespace"
            try:
                marker=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            except FileExistsError:
                marker=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW,dir_fd=fd)
                with os.fdopen(marker,"rb") as stream:
                    m=os.fstat(marker)
                    if not stat.S_ISREG(m.st_mode) or m.st_uid!=os.geteuid() or m.st_nlink!=1 or m.st_mode&0o077:
                        raise ValueError()
                    salt=stream.read(33)
                    if len(salt)!=32:
                        raise ValueError()
            else:
                with os.fdopen(marker,"wb") as stream:
                    salt=secrets.token_bytes(32)
                    stream.write(salt)
                    stream.flush()
                    os.fsync(marker)
                os.fsync(fd)
            env["FERRYLIGHT_TEST_NAMESPACE"]=hashlib.sha256(f"{st.st_dev}:{st.st_ino}:".encode()+salt).hexdigest()
        yield env
    finally:
        os.close(fd)


def unique(items):
    result=dict(items)
    if len(result)!=len(items):
        raise ValueError()
    return result


def sync_catalog(args):
    """Refresh metadata only. No password acquisition, hooks or web listener."""
    parser=Arguments(allow_abbrev=False)
    parser.add_argument("--client",required=True,type=Path)
    parser.add_argument("--test-ca",type=Path)
    parser.add_argument("-u","--username",required=True,action="append")
    parser.add_argument("-d","--directory",required=True,action="append",type=Path)
    parser.add_argument("--watch-with-interval",type=int,default=0)
    parser.add_argument("--no-progress-bar",action="store_true")
    parser.set_defaults(webui_api=False,log_level="info")
    a=parser.parse_args(args)
    if (len(a.username)!=len(a.directory) or len(a.username)>8 or len(set(a.username))!=len(a.username)
            or not 0<=a.watch_with_interval<=86400 or not a.client.is_absolute()):
        return 2
    extra=[]
    if a.test_ca:
        if os.getenv("FERRYLIGHT_TEST_VAULT")!="disposable":
            return 2
        extra=["--test-ca",str(a.test_ca)]
    jobs=[]
    for i,(owner,root) in enumerate(zip(a.username,a.directory,strict=True)):
        if (not re.fullmatch("[a-z][a-z0-9_-]{0,63}",owner) or not root.is_absolute()
                or root.resolve(strict=True)!=root or not root.is_dir()
                or root.stat().st_uid!=os.geteuid() or root.stat().st_mode & 0o077
                or any(d==root or d in root.parents or root in d.parents for d in a.directory[:i])):
            return 2
        profile=argparse.Namespace(username=owner,directory=root,notification_script=None,notification_email=None)
        jobs.append((profile,os.environ.copy(),[str(a.client),"-u",owner,*extra]))
    return watch(a,jobs,None)


def browser_login(command,address,api,web_code,announce):
    """One loopback form per native prompt. No credentials in URLs, argv, logs or files."""
    import pty
    import select
    import termios
    import urllib.parse
    class Form(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def setup(self):
            self.request.settimeout(1)
            super().setup()

        def reply(self,status,body=b"",mime="text/html; charset=utf-8"):
            self.send_response_only(status)
            self.send_header("Content-Type",mime)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'none'; form-action 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get_all("Host")!=[host]:
                return self.reply(403)
            if self.path in ("/api/status","/api/activity"):
                if not api:
                    return self.reply(404)
                # Auth-only sessions have no transfer queue or activity log.
                state="need_password" if stage=="password" else "need_mfa"
                data=dict(total=0,files=[]) if self.path=="/api/activity" else dict(
                    state=state,status=state,error=None,downloaded_total=0,
                    progress=dict(photos_count=0,photos_counter=0,photos_percent=0,last_message="",waiting_seconds=0))
                return self.reply(200,json.dumps(data).encode(),"application/json")
            if self.path!="/":
                return self.reply(403)
            fields=('<label>Account <input name="account" autocomplete="off"></label>' if stage=="password" else "")
            self.reply(200,('<!doctype html><title>Ferrylight</title><form method="post" autocomplete="off" action="/'+stage+'">'
                '<input type="hidden" name="nonce" value="'+nonce+'">'+fields+
                '<label>'+stage+' <input type="password" autocomplete="off" name="'+stage+'"></label>'
                '<button>Continue</button><button name="cancel" value="1">Cancel</button></form>').encode())

        def do_POST(self):
            size=self.headers.get_all("Content-Length") or []
            # Reject untrusted origins first, including on read-only routes.
            if (self.path in ("/api/status","/api/activity")
                and self.headers.get_all("Host")==[host] and self.headers.get_all("Origin")==["http://"+host]
                and "Transfer-Encoding" not in self.headers and size==["0"]):
                return self.reply(405)
            if (self.path!="/"+stage or self.headers.get_all("Host")!=[host]
                or self.headers.get_all("Origin")!=["http://"+host] or "Transfer-Encoding" in self.headers
                or self.headers.get_all("Content-Type")!=["application/x-www-form-urlencoded"]
                or len(size)!=1 or not re.fullmatch("[1-9][0-9]{0,3}",size[0])):
                return self.reply(403)
            try:
                raw=self.rfile.read(int(size[0]))
                fields=urllib.parse.parse_qs(raw.decode("ascii"),keep_blank_values=True,strict_parsing=True,
                                             errors="strict",max_num_fields=4)
            except ValueError:
                return self.reply(400)
            if (time.monotonic()>=end or len(raw)!=int(size[0]) or len(fields.get("nonce",[]))!=1 or
                not secrets.compare_digest(fields["nonce"][0].encode(),nonce.encode())):
                return self.reply(403)
            if fields.get("cancel")==["1"]:
                self.server.values=[]
                return self.reply(200,b"Cancelled")
            keys=["account","password"] if stage=="password" else ["code"]
            if set(fields)!={"nonce",*keys} or any(len(fields[k])!=1 for k in keys):
                return self.reply(400)
            values=[fields[k][0] for k in keys]
            if (any(not v.isprintable() or not 1<=len(v.encode())<=1024 for v in values)
                or stage=="code" and not re.fullmatch("[0-9]{6}",values[0])):
                return self.reply(400)
            self.server.values=values
            self.reply(200,b'<a href="/">Continue if another prompt is required</a>')

    with HTTPServer((address,0),Form) as server:
        server.handle_error=lambda *_:None
        host=f"{address}:{server.server_port}"
        server.timeout=.25
        end=time.monotonic()+120
        master,slave=pty.openpty()
        try:
            with subprocess.Popen(command,stdin=slave,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0) as child:
                try:
                    for stage in ("password","code"):
                        prompts=[b"Apple ID: ",b"Password: "] if stage=="password" else [b"Verification code: "]
                        for index,prompt in enumerate(prompts):
                            line=b""
                            while len(line)<len(prompt):
                                if not select.select([child.stderr],[],[],max(0,end-time.monotonic()))[0]:
                                    return 130
                                part=child.stderr.read(len(prompt)-len(line))
                                if not part:
                                    break
                                line=(line+part).lstrip(b"\n")
                            if not line:
                                break
                            if line!=prompt or termios.tcgetattr(slave)[3]&termios.ECHO:
                                return 1
                            if not index:
                                server.values=None
                                nonce=secrets.token_urlsafe(32)
                                if stage=="password" and announce:
                                    print("http://"+host,flush=True)
                                if stage=="code" and not web_code:
                                    if sys.stdin.isatty():
                                        import getpass
                                        import warnings
                                        with warnings.catch_warnings():
                                            warnings.simplefilter("error",getpass.GetPassWarning)
                                            value=getpass.getpass("Verification code: ")
                                    else:
                                        if not select.select([sys.stdin],[],[],max(0,end-time.monotonic()))[0]:
                                            return 130
                                        value=sys.stdin.readline(10).rstrip("\r\n")
                                    if not re.fullmatch("[0-9]{6}",value):
                                        return 1
                                    server.values=[value]
                                while server.values is None and time.monotonic()<end and child.poll() is None:
                                    server.handle_request()
                                if not server.values:
                                    return 130
                            value=server.values[index].encode()+b"\n"
                            if os.write(master,value)!=len(value):
                                return 1
                            server.values[index]=""
                        else:
                            continue
                        break
                    out,err=child.communicate(timeout=max(.1,end-time.monotonic()))
                    result=json.loads(out,object_pairs_hook=unique)
                    ok=child.returncode==0 and result["stage"]=="login" and result["ok"] and result["authenticated"]
                    print(json.dumps(dict(index=1,ok=bool(ok)),separators=(",",":")),flush=True)
                    return int(not ok)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
        finally:
            os.close(slave)
            os.close(master)


def direct_profiles(args):
    """Restore a protected profile, or explicitly reauthenticate its bound owner."""
    class DirectArgs(argparse.ArgumentParser):
        def error(self, message):
            self.exit(2, "Invalid direct options\n")
    parser=DirectArgs(allow_abbrev=False,add_help=False)
    parser.add_argument("--print-webui-url",action="store_true")
    parser.add_argument("--smtp-retry",action="store_true")
    parser.add_argument("--notification-label")
    parser.add_argument("--webui-api",action="store_true")
    parser.add_argument("--webui-host",choices=["127.0.0.1","127.0.0.2"])
    parser.add_argument("--client",required=True)
    parser.add_argument("--local-ca")
    parser.add_argument("--port",type=int)
    parser.add_argument("-u","--username",action="append",default=[])
    parser.add_argument("--password-provider",action="append",choices=PROVIDERS)
    secret=parser.add_mutually_exclusive_group()
    secret.add_argument("--password","-p",choices=["-"])
    secret.add_argument("--password-stdin",action="store_true")
    parser.add_argument("--mfa-no-auto-push",action="store_true")
    parser.add_argument("--cookie-directory",type=Path)
    parser.add_argument("--adp-web-access",action="store_true")
    parser.add_argument("--mfa-provider",choices=["console","webui"])
    parser.add_argument("--smtp-host",choices=["127.0.0.1","127.0.0.2"])
    parser.add_argument("--smtp-port",type=int)
    parser.add_argument("--smtp-username")
    parser.add_argument("--smtp-password",choices=["-"])
    parser.add_argument("--smtp-no-tls",action="store_true")
    parser.add_argument("--notification-email")
    parser.add_argument("--notification-email-from")
    parser.add_argument("--notification-script")
    parser.add_argument("--watch-with-interval",type=int,default=0)
    parser.add_argument("--no-progress-bar",action="store_true")
    parser.add_argument("--log-level",choices=["debug","info","error"],default="info")
    parser.add_argument("--library",default="PrimarySync")
    parser.add_argument("--domain",choices=["com","cn"])
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--auth-only",action="store_true")
    group.add_argument("--list-libraries",action="store_true")
    group.add_argument("-l","--list-albums",action="store_true")
    a=parser.parse_args(args)
    if a.password_stdin:
        a.password="-"
    a.fallback=a.password_provider==["keyring","console"]
    if len(a.password_provider or [])>1 and not a.fallback:
        parser.error("")
    a.password_provider=a.password_provider[-1] if a.password_provider else None
    if (len(a.username)>8 or len(set(a.username))!=len(a.username) or
            any(not re.fullmatch(r"[a-zA-Z0-9_]{1,48}",u) for u in a.username) or
            a.library!="PrimarySync" or not 0<=a.watch_with_interval<=86400 or
            (a.local_ca is None)!=(a.port is None) or a.port is not None and
            (not 0<a.port<65536 or not a.local_ca) or
            a.notification_script and not Path(a.notification_script).is_absolute()):
        parser.error("")
    if not a.username:
        allowed={"client","local_ca","port","password_provider","auth_only","no_progress_bar","username","fallback"}
        defaults=parser.parse_args(["--client",a.client,"--auth-only"])
        if (a.auth_only and a.password_provider in ("console","keyring") and
                all(getattr(a,k)==v for k,v in vars(defaults).items() if k not in allowed)):
            return 0
        parser.error("")
    # A vault key is never a public account name. Require a separate,
    # explicit display label for a single TLS email destination.
    if a.notification_label is not None and (
            not a.auth_only or len(a.username)!=1 or not a.notification_email or a.notification_script
            or a.smtp_no_tls or a.watch_with_interval or a.cookie_directory or a.password_provider
            or a.smtp_retry or a.adp_web_access or a.password or a.webui_api
            or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,47}",a.notification_label)
            or a.notification_label.casefold()==a.username[0].casefold()):
        parser.error("")
    if a.smtp_retry and not a.notification_email:
        parser.error("")
    if a.print_webui_url and (a.log_level=="error" or not (a.webui_api or a.password_provider=="webui")):
        parser.error("")
    a.print_webui_url=a.print_webui_url or (sys.stdout.isatty() and a.log_level!="error")
    if a.password_provider=="webui" or a.mfa_provider=="webui":
        if (a.password_provider!="webui" or not a.auth_only or len(a.username)!=1
            or a.watch_with_interval or a.cookie_directory or a.adp_web_access or a.password or a.mfa_no_auto_push
            or a.domain=="cn" or a.notification_script or a.notification_email or a.notification_email_from
            or a.smtp_host or a.smtp_port is not None or a.smtp_username or a.smtp_password or a.smtp_no_tls):
            parser.error("")
        peer=[] if a.port is None else ["--local-ca",a.local_ca,"--port",str(a.port)]
        return browser_login([a.client,"direct",*peer,a.username[0],"login","--resend"],a.webui_host or "127.0.0.1",a.webui_api,a.mfa_provider=="webui",a.print_webui_url)
    if a.webui_host=="127.0.0.2":
        parser.error("")
    if a.fallback and (a.cookie_directory or a.domain=="cn" or a.webui_api):
        parser.error("")
    if a.domain=="cn" and (not a.auth_only or a.adp_web_access):
        parser.error("")
    if a.adp_web_access and (not a.auth_only or len(a.username)!=1 or a.watch_with_interval or a.password or a.password_provider not in (None,"keyring")):
        parser.error("")
    if a.cookie_directory and (not a.auth_only or len(a.username)!=1 or a.watch_with_interval):
        parser.error("")
    if a.password:
        if sys.stdin.isatty() or a.password_provider not in (None,"parameter"):
            parser.error("")
        # Owner, password and optional code stay on the child's private input.
        a.password_provider="console"
    elif a.password_provider=="parameter":
        if a.auth_only and len(a.username)==1 and not a.watch_with_interval:
            print('{"index":1,"ok":false}')
            return 1
        parser.error("")
    if (a.mfa_provider or a.mfa_no_auto_push) and a.password_provider!="console":
        parser.error("")
    if a.password_provider=="console":
        # Direct reads the terminal itself with echo disabled. A pipe must
        # belong to exactly one owner and cannot share notification input.
        if (len(a.username)!=1 or not a.auth_only or a.watch_with_interval or a.log_level=="error" and a.webui_api
                or a.notification_script or a.notification_email or a.smtp_password):
            parser.error("")
    # Only a local sink, explicit recipients, and no credentials without STARTTLS.
    mail_secret=None
    a.test_ca=a.local_ca
    if any(v is not None for v in (a.smtp_host,a.smtp_port,a.smtp_username,a.smtp_password,
                                    a.notification_email,a.notification_email_from)) or a.smtp_no_tls:
        if (not a.smtp_host or not a.smtp_port or not 1024<=a.smtp_port<=65535 or not a.notification_email
                or (a.smtp_username is None)!=(a.smtp_password is None)
                or a.smtp_no_tls and (a.smtp_password or not a.local_ca)):
            parser.error("")
        for addr in (a.smtp_username,a.notification_email,a.notification_email_from):
            if addr is not None and not re.fullmatch(r"[a-z0-9._+-]{1,48}@example\.invalid",addr):
                parser.error("")
        if a.smtp_password:
            if sys.stdin.isatty():
                parser.error("")
            mail_secret=sys.stdin.buffer.readline(4097).rstrip(b"\r\n").decode("ascii")
            if not 1<=len(mail_secret)<=4094 or not mail_secret.isprintable():
                parser.error("")
    if a.webui_api and not a.watch_with_interval and a.password_provider!="console" or a.webui_host and not a.webui_api:
        parser.error("")
    a.webui_host=a.webui_host or "127.0.0.1"
    if a.password_provider=="console" and a.webui_api:
        if not approval(a):
            return 130
        a.webui_api=False
    feed=Feed()
    worker=None
    try:
        if a.webui_api:
            worker=threading.Thread(target=approval,args=(a,feed),daemon=True)
            worker.start()
            if not feed.ready.wait(3):
                return 1
        if a.cookie_directory:
            # Namespace only. Never read untrusted cookies or write plaintext session data.
            a.cookie_directory=Path.cwd()/a.cookie_directory
            with profile_lock(a) as env:
                scope=env["FERRYLIGHT_TEST_NAMESPACE"]
                a.username=["ns_"+hashlib.sha256((scope+":"+a.username[0]).encode()).hexdigest()[:40]]
                return profile_loop(a,feed,mail_secret)
        return profile_loop(a,feed,mail_secret)
    finally:
        feed.stop.set()
        if worker:
            worker.join(timeout=2)


def profile_loop(a,feed,mail_secret):
    states=[dict(status="starting",cycles=0) for _ in a.username]
    def publish(i,state):
        states[i]=dict(status=state,cycles=states[i]["cycles"]+int(state=="idle"))
        feed.snapshot=dict(states[i],profiles=states.copy())
    peer=[] if a.port is None else ["--local-ca",a.local_ca,"--port",str(a.port)]
    op=["relogin"] if a.password_provider=="console" else ["restore"] if a.auth_only else ["libraries"] if a.list_libraries else ["albums",a.library]
    if a.domain=="cn":
        peer.append("--cn")
    if (a.password_stdin or a.cookie_directory or a.domain=="cn") and a.password_provider=="console":
        op=["login"] # the library refuses to overwrite an existing profile
    literal = a.password and not a.password_stdin
    if a.fallback or (literal and not a.cookie_directory):
        # Never change an existing owner or retry after a network or authentication failure.
        result=subprocess.run([a.client,"direct",*peer,a.username[0],"restore"],stdin=subprocess.DEVNULL,
                              capture_output=True,timeout=60)
        state=json.loads(result.stdout,object_pairs_hook=unique)
        if state.get("stage")!="vault":
            ok=result.returncode==0 and state["stage"]=="restore" and state["authenticated"] and state["ok"]
            print(json.dumps(dict(index=1,ok=bool(ok)),separators=(",",":")))
            if literal and not a.no_progress_bar and a.log_level!="error":
                print("1/1 profiles checked",file=sys.stderr)
            return int(not ok)
        op=["login"] # the native library also refuses an unreadable or existing profile
    if literal:
        op.append("--literal-dash")
    if a.adp_web_access:
        op=["web-access"]
    elif (a.mfa_provider=="console" or a.fallback) and not a.mfa_no_auto_push:
        op.append("--resend")
    while True:
        failed=False
        for index,user in enumerate(a.username,1):
            if feed.stop.is_set():
                return 130
            publish(index-1,"reading")
            # Wait for the previous child to stop before advancing to another vault.
            interactive=a.password_provider=="console"
            with subprocess.Popen([a.client,"direct",*peer,user,*op],stdin=None if interactive else subprocess.DEVNULL,
                                  stdout=subprocess.PIPE,stderr=None if interactive else subprocess.DEVNULL) as child:
                try:
                    end=time.monotonic()+180
                    while True:
                        if feed.stop.is_set():
                            child.kill()
                            child.wait()
                            return 130
                        try:
                            output=child.communicate(timeout=.25)[0]
                            break
                        except subprocess.TimeoutExpired:
                            if time.monotonic()>=end:
                                raise
                except (KeyboardInterrupt,subprocess.TimeoutExpired):
                    child.kill()
                    child.wait()
                    raise
            if child.returncode==130:
                return 130
            result=json.loads(output,object_pairs_hook=unique)
            ok=child.returncode==0 and result["ok"] and result["authenticated"] and result["stage"]==op[0]
            line=dict(index=index,ok=bool(ok))
            if ok and a.list_libraries:
                line["libraries"]=result["libraries"]
            if ok and a.list_albums:
                line["albums"]=result["albums"]
                line["collections"]=result["collections"]
            if not ok:
                failed=True
                if result.get("reauthRequired") is True and (a.notification_script or a.notification_email):
                    label=a.notification_label
                    channel=argparse.Namespace(**dict(vars(a),username=label or f"Profile {index}",direct_notice=not label))
                    if label and not a.no_progress_bar and a.log_level!="error":
                        print(time.strftime("%Y-%m-%d %H:%M:%S")+" INFO     Sending 'two-step expired' notification via email...",flush=True)
                    line["notified"]=notify(channel,mail_secret)
                    if label:
                        # Keep explicit failures visible without SMTP response text.
                        if not line["notified"]:
                            print(time.strftime("%Y-%m-%d %H:%M:%S")+" ERROR    Notification of the required MFA failed",flush=True)
                        return 1
            publish(index-1,"idle" if ok else "failed")
            print(json.dumps(line,separators=(",",":")),flush=True)
            if not a.no_progress_bar and a.log_level!="error":
                print(f"{index}/{len(a.username)} profiles checked",file=sys.stderr,flush=True)
        if failed or not a.watch_with_interval:
            return int(failed)
        feed.deadline=time.monotonic()+a.watch_with_interval
        feed.resume.wait(a.watch_with_interval)
        feed.resume.clear()
        feed.deadline=0
        if feed.stop.is_set():
            return 130


def run():
    if sys.argv[1:2]==["--direct-profiles"]:
        return direct_profiles(sys.argv[2:])
    if sys.argv[1:2]==["--sync-catalog"]:
        return sync_catalog(sys.argv[2:])
    a=parse()
    if os.environ.get("FERRYLIGHT_TEST_VAULT")!="disposable":
        return 2
    raw=sys.stdin.buffer.read(4097)
    if len(raw)>4096:
        return 2
    data=json.loads(raw or b"{}",object_pairs_hook=unique)
    if not isinstance(data,dict):
        return 2
    mail_secret=None
    if a.smtp_password:
        mail_secret=data.pop("smtp_fixture",None)
        if not isinstance(mail_secret,str) or not re.fullmatch("[0-9a-f]{32}",mail_secret):
            return 2
    profiles=a.profiles
    if a.directory and data:
        return 2
    inputs=([{} for _ in profiles] if not data else
            data["profiles"] if set(data)=={"profiles"} else [data])
    if not isinstance(inputs,list) or len(inputs)!=len(profiles):
        return 2
    for item in inputs:
        if not isinstance(item,dict) or (not item and a.providers[0]!="keyring"):
            return 2
        if item and (set(item)!={"port","proof","channel"} or item["channel"] not in ("device","sms")
                     or type(item["port"]) is not int or not 1024<=item["port"]<=65535
                     or not isinstance(item["proof"],str) or not re.fullmatch("[a-fA-F0-9]{40}",item["proof"])
                     or a.mfa_no_auto_push and item["channel"]=="device"):
            return 2
    binary=str(a.client.resolve(strict=True))
    with contextlib.ExitStack() as stack:
        jobs=[(p,stack.enter_context(profile_lock(p)),[binary,"-u",p.username,"--test-ca",a.test_ca])
              for p in profiles]
        if a.directory:
            if len(set(a.username))!=len(a.username):
                # Before a duplicate-owner refresh, require independent
                # existing snapshots and verify every scope without network.
                for profile,env,cmd in jobs:
                    check=subprocess.run([*cmd,"--cache",profile.directory,"--offline"],env=env,
                                         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL,timeout=10)
                    if check.returncode:
                        return 2
            return watch(a,jobs,mail_secret)
        status=0
        for (profile,env,cmd),item in zip(jobs,inputs):
            try:
                result=authenticate(profile,env,cmd[0],cmd[1:],item,mail_secret)
            except (OSError,ValueError,subprocess.TimeoutExpired):
                print("Automation failed",file=sys.stderr)
                result=1
            if result==130:
                return result
            status=max(status,result)
        return status


def authenticate(a,env,binary,args,data,mail_secret):
    for provider in a.providers:
        if provider=="keyring":
            p=subprocess.run([binary,"session","status",*args],env=env,stdin=subprocess.DEVNULL,
                             capture_output=True,timeout=30)
            if p.returncode and p.stderr.strip() in (b"Denied",b"Expired"):
                continue
            break
        if set(data)!={"port","proof","channel"} or data["channel"] not in ("device","sms"):
            return 2
        if (provider=="webui" or a.mfa_provider=="webui") and not approval(a):
            return 130
        data.update(region=a.domain,approve=a.adp_web_access,
                    trust=True,resend=False,code="fixture-code")
        p=subprocess.run([binary,"session","login",*args],env=env,input=json.dumps(data).encode(),timeout=30,capture_output=True)
        break
    if p.returncode and p.stderr.strip()==b"Expired":
        if not notify(a,mail_secret) and not getattr(a,"hook_failed",False):
            raise ValueError()
        diagnostic(a,"expired")
    elif a.log_level!="error" or p.returncode:
        print("Session unavailable" if p.returncode else "Session active",file=sys.stderr)
    return p.returncode


if __name__=="__main__":
    try:
        def interrupt(signum,frame):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM,interrupt)
        sys.exit(run())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception:
        sys.exit("Automation failed")
