"""Public single-switch inputs for installed and pinned subprocesses. No recorded replies."""
import threading
import time
import ctypes
import os
import struct
import shlex
import hashlib
import json

import network
from pathlib import Path

MEDIA = {
    "auto-delete": [], "delete-after-download": [], "delete-list": ["list"],
    "delete-list-allow-undated": [], "delete-list-max": ["51"], "keep-icloud-recent-days": ["2"],
    "keep-unicode-in-filenames": [], "prune-orphans": [], "prune-orphans-adopt-existing": [],
    "temp-suffix": [".partial"], "threads-num": ["3"], "use-os-locale": [],
    "username": ["alice"], "watch-with-interval": ["1"],
}
MAIL = {"smtp-host":["127.0.0.1"],"smtp-port":["PORT"],"smtp-username":["user@example.invalid"],
        "smtp-password":["-"],"smtp-no-tls":[],"notification-email":["target@example.invalid"],
        "notification-email-from":["source@example.invalid"],"notification-script":["HOOK"]}
AUTH = {"no-progress-bar": [], "adp-web-access":[], "cookie-directory":["private"], "domain":["cn"], "log-level":["error"],
        "mfa-no-auto-push":[], "mfa-provider":["console"], "password":["-"], "password-provider":["console"],
        "webui-host":["127.0.0.1"], "webui-api":[]}
INCOMPLETE=("smtp-host","smtp-port","smtp-password","smtp-username","notification-email")
FLAGS = MEDIA | MAIL | AUTH
assert len(FLAGS)==33


def args(name, side):
    base=[] if name=="username" else ["--username","alice"]
    if name in MEDIA:
        if name.startswith("prune"):
            base+=["--library","SharedSync-one"]
        if not name.startswith("delete-list"):
            base+=["--directory","out","--folder-structure","{:%Y/%B}" if name=="use-os-locale" else "none"]
        if name.startswith("delete-list-"):
            base+=["--delete-list","list"]
        if name=="prune-orphans-adopt-existing":
            base+=["--prune-orphans"]
    else:
        base+=["--auth-only"]
    if name in MAIL and name!="notification-script":
        for key in ["smtp-host","smtp-port","notification-email","smtp-username","smtp-password"]:
            if key!=name and (key not in {"smtp-username","smtp-password"} or name in {"smtp-username","smtp-password"}):
                base+=["--"+key,*MAIL[key]]
    if name in {"smtp-username","smtp-password"}:
        base+=["--notification-email-from","source@example.invalid"]
    if name=="mfa-no-auto-push":
        base+=["--password-provider","console","--mfa-provider","console"]
    if name=="mfa-provider":
        base+=["--password-provider","console"]
    if name.startswith("webui-"):
        base+=["--password-provider","console"]
        if name=="webui-host":
            base+=["--webui-api"]
    return base+(["--"+name,*FLAGS[name]] if side else [])


def prepare(root,name):
    (root/"out").mkdir(mode=0o700)
    (root/"private").mkdir(mode=0o700)
    if name.startswith("delete-list"):
        rows=["asset.JPG\t"+str(len(network.JPEG))+("" if name.endswith("undated") else "\t1700000000")]
        if name=="delete-list-max":
            rows += [f"absent{i}.jpg\t1\t1700000000" for i in range(50)]
        (root/"list").write_text("\n".join(rows)+"\n")
    if name.startswith("prune") or name=="auto-delete":
        (root/"out/asset.JPG").write_bytes(network.JPEG)
        (root/"out/unmanaged").write_bytes(b"keep")
    hook=root/"notice"
    hook.write_text('#!/bin/sh\ntest "$#" = 0 && echo ok >> '+shlex.quote(str(root/"seen"))+"\n")
    hook.chmod(0o700)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def files(root):
    paths=[root/"seen",*(root/"out").rglob("*")]
    return [[str(p.relative_to(root)),digest(p.read_bytes())] for p in sorted(paths) if p.is_file() and not p.is_symlink()]


def bound(rows,program):
    return dict(revision=os.environ["EXPECTED_SHA"],run=os.environ["GITHUB_RUN_ID"],attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                program=program,cases=rows)


def stamp(name):
    fields=[name,args(name,0),args(name,1),digest(network.JPEG),1700000000000,
            "SharedSync-one" if name.startswith("prune") else "PrimarySync","alice","v2",
            digest(Path(__file__).read_bytes())]
    return digest(json.dumps(fields,separators=(",",":")).encode())

class Requests:
    """Overlap is sampled while the first response is intentionally held."""
    def __init__(self):
        self.lock=threading.Lock()
        self.pending=0
        self.peak=0

    def hold(self):
        with self.lock:
            self.pending+=1
            self.peak=max(self.peak,self.pending)
        time.sleep(.15)
        with self.lock:
            self.pending-=1


class Parts:
    """Observe short-lived staging names without modifying either writer."""
    def __init__(self,root):
        libc=ctypes.CDLL(None,use_errno=True)
        self.fd=libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
        assert self.fd>=0 and libc.inotify_add_watch(self.fd,os.fsencode(root/"out"),0x100)>=0

    def close(self):
        names=[]
        try:
            while True:
                data=os.read(self.fd,65536)
                while data:
                    _,mask,_,size=struct.unpack_from("iIII",data)
                    name=data[16:16+size].rstrip(b"\0")
                    assert not mask & 0x4000
                    for suffix in (b".part",b".partial"):
                        if name.endswith(suffix):
                            names.append(suffix.decode())
                    data=data[16+size:]
        except BlockingIOError:
            return names
        finally:
            os.close(self.fd)


def environment(env,root,name):
    if name=="use-os-locale":
        # Synthetic LC_TIME with an unmistakable change, independent of installed language packs.
        data=Path("/usr/lib/locale/C.utf8/LC_TIME").read_bytes()
        assert b"November" in data
        time_dir=root/"locales"/"zz_ZZ"
        time_dir.mkdir(parents=True)
        (time_dir/"LC_TIME").write_bytes(data.replace(b"November",b"Novembre").replace("November".encode("utf-32le"),"Novembre".encode("utf-32le")))
        env.pop("LC_ALL",None)
        env.update(LANG="C.UTF-8",LC_TIME="zz_ZZ",LOCPATH=str(time_dir.parent))
    return env


def watch_boundary(out, reference):
    """Count complete passes only at a flushed boundary of the one-second watch."""
    import re
    if not out or not out.endswith(b"\n"):
        return 0
    events=[b"DEBUG    Authenticating...",b"INFO     All photos and videos have been downloaded"]
    if reference:
        events.append(b"INFO     Waiting for 1 sec...")
    lines=out.splitlines()
    if lines[-1][20:]!=events[-1]:
        return 0
    matched=0
    for line in lines:
        if line[20:] in events:
            if (not re.fullmatch(rb"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ",line[:20])
                    or line[20:]!=events[matched%len(events)]):
                return 0
            matched+=1
    return matched//len(events) if matched>=2*len(events) else 0


def communicate(p,data,watch,*,reference=False):
    import signal
    import subprocess
    started=time.monotonic_ns()
    try:
        if not watch:
            out,err=p.communicate(data,timeout=35)
            return out,err,None
        # TimeoutExpired.output contains the cumulative pipe, including partial
        # lines. Resume draining the same process, never send the input twice.
        deadline=started+6_000_000_000
        timeout=5
        while True:
            try:
                p.communicate(data,timeout=timeout)
            except subprocess.TimeoutExpired as pending:
                data=None
                prefix=pending.output
            else:
                raise AssertionError("watch exited before SIGINT")
            if watch_boundary(prefix,reference):
                break
            remaining=deadline-time.monotonic_ns()
            if remaining<=0:
                raise TimeoutError("no complete watch pass in signal window")
            timeout=min(.01,remaining/1e9)
        sent=time.monotonic_ns()
        assert started+5_000_000_000<=sent<deadline and p.poll() is None
        p.send_signal(signal.SIGINT)
        out,err=p.communicate(timeout=6)
        ended=time.monotonic_ns()
        assert out==prefix and p.returncode==-signal.SIGINT
        return out,err,[int(signal.SIGINT),5,(sent-started)//1000000,(ended-sent)//1000000,p.returncode]
    finally:
        if p.poll() is None:
            p.kill()
            p.communicate()


def terminal_process(cmd,data,root,env):
    """Drain the PTY and stderr concurrently until EOF, including output beyond 64 KiB."""
    from concurrent.futures import ThreadPoolExecutor
    import errno,pty,select,subprocess,time

    def drain(fd):
        end=time.monotonic()+26
        output=bytearray()
        while True:
            if not select.select([fd],[],[],max(0,end-time.monotonic()))[0]:
                raise TimeoutError("terminal output incomplete")
            try:
                chunk=os.read(fd,65536)
            except OSError as error:
                if error.errno!=errno.EIO:raise
                break  # Linux PTY end-of-file after the last slave closes
            if not chunk:break
            output.extend(chunk)
            if len(output)>1024*1024:raise ValueError("terminal output too large")
        return bytes(output)

    master,slave=pty.openpty()
    try:
        with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=slave,stderr=subprocess.PIPE,cwd=root,env=env) as child:
            os.close(slave)
            slave=None
            with ThreadPoolExecutor(max_workers=1) as pool:
                output=pool.submit(drain,master)
                try:
                    _,err=child.communicate(data,timeout=25)
                finally:
                    if child.poll() is None:child.kill()
                return subprocess.CompletedProcess(cmd,child.returncode,output.result(),err)
    finally:
        os.close(master)
        if slave is not None:os.close(slave)


def terminal_progress(binary,work,peer=None):
    """Use a real stdout terminal while capturing stderr separately."""
    import secrets
    from automation_study import cli,isolated
    import tempfile
    trials=[]
    for quiet in (False,True):
        with tempfile.TemporaryDirectory(dir=work) as directory:
            root=Path(directory)
            (root/"out").mkdir(mode=0o700)
            flags=["-u","alice","-d","out","--folder-structure","none"]+["--no-progress-bar"]*quiet
            if peer:
                path=root/".pyicloud"
                path.mkdir(mode=0o700)
                (path/"alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
                peer.flag="progress"
                peer.removed=set()
                peer.calls=[]
                env=isolated(root)
                cmd=cli(peer.server_port)
                data=b""
            else:
                network.mode="matrix"
                network.blob=network.JPEG
                network.calls.clear()
                network.server.counter=None
                cmd=[binary,"gateway","--allow-loopback","--session",str(Path(work)/"session")]
                data=network.probes().encode()
                env=dict(os.environ,PATH="/nonexistent")
            result=terminal_process([*cmd,*flags],data,root,env)
            output=result.stdout
            if peer:
                calls=peer.calls
            else:
                assert all(auth=="Bearer "+network.secret for _,auth,_ in network.calls)
                calls=[[path.partition("?")[0],span] for path,_,span in network.calls]
            import stream_capture
            from option_effects import clock_rows
            ident=secrets.token_hex(16)
            stamps=clock_rows(output)
            progress=(b"\r" in result.stderr and b"it/s" in result.stderr)
            if not peer and result.stderr==b"1 resources published\n2 resources published\n":
                progress=True
            stream_capture.record("tty",[ident,flags,stamps,progress],result.returncode,output,result.stderr)
            trials.append(dict(id=ident,argv=flags,status=result.returncode,files=files(root),server=calls,
                               out=digest(output),err=digest(result.stderr),progress=progress,clock=stamps))
    return trials
