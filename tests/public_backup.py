"""Paired public command trials with isolated local sessions and a reversible in-memory trash."""
import json, os, secrets, subprocess, tempfile, threading, time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import stream_capture
from policy_edges import cases, ITEMS, BODIES, digest

ARGV=["-u","alice","-d","out","--folder-structure","none","--delete-after-download"]
ZONE="PrimarySync"


def source(reason,keys,i,step):
    return digest(json.dumps([ARGV[:-1] if step=="off" else ARGV,step,reason,i,digest(BODIES[reason]),[[k,digest(ITEMS[k])] for k in keys]],
                             separators=(",",":")).encode())


def capture(row,p,calls,argv):
    result=dict(row,id=secrets.token_hex(16),argv=list(argv),trace=calls,
                source=source(row["reason"],list(ITEMS)[:row["size"]],row["position"],row["step"]))
    stream_capture.record("public409",[result["id"],result["source"],row["step"]],p.returncode,p.stdout,p.stderr)
    stream_capture.observation("public409",result["reason"],result["step"],result)
    return result


def approval(origin,folder,k):
    m=folder.stat()
    return digest(json.dumps(["trash-v1",origin,"alice",ZONE,[m.st_dev,m.st_ino],k,"1",k+".JPG",
                              len(ITEMS[k]),digest(ITEMS[k])],separators=(",",":")).encode())


class Gateway(BaseHTTPRequestHandler):
    def log_message(self,*a): pass

    def send(self,value,status=200,cut=False):
        if isinstance(value,dict):value["owner"]="alice"
        data=value if isinstance(value,bytes) else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type","application/octet-stream" if self.path.startswith("/media?") else "application/json")
        self.send_header("Content-Length",str(len(data)+int(cut)))
        self.end_headers()
        self.wfile.write(data)

    def serve(self):
        s=self.server
        if self.headers.get("Authorization")!="Bearer "+s.marker:
            s.bad=True
            return self.send({},403)
        if self.command=="GET":
            if self.path=="/libraries":
                s.calls.append("libraries")
                return self.send(dict(libraries=[dict(zone=ZONE,indexed=True)]))
            if s.fault=="cut-page" and self.path=="/pages?zone="+ZONE+"&cursor=lost":
                s.calls.append("lost")
                return self.send({},400)
            if self.path=="/pages?zone="+ZONE:
                s.calls.append("pages")
                changes=[]
                for k in s.keys:
                    if k in s.removed: continue
                    master=dict(filenameEnc=dict(type="STRING",value=k+".JPG"),resOriginalFileType=dict(value="public.jpeg"),
                                resOriginalRes=dict(value=dict(size=len(ITEMS[k]),sha256=digest(ITEMS[k]))))
                    if s.fault=="live":master["resOriginalVidComplRes"]=master["resOriginalRes"]
                    changes.append(dict(id=k,backupVersion="1",master=master,kind="image",asset=dict(assetDate=dict(value=1700000000000))))
                page=dict(zone=ZONE,status=200,changes=changes,token=s.token)
                if s.fault=="cut-page":page["next"]="lost"
                return self.send(page)
            for k in s.keys:
                if self.path==f"/media?zone={ZONE}&id={k}&size=original" and self.headers.get("Range")=="bytes=0-":
                    s.calls.append("media-"+k)
                    return self.send(ITEMS[k] if s.fault!="bytes" else b"corrupt")
        if self.command=="POST" and self.path=="/assets/trash":
            data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            k=data["asset"]
            if k in s.keys and k not in s.removed and data==dict(owner="alice",zone=ZONE,base=s.token,asset=k,
                    version="1",approval=approval(s.origin,s.folder,k),trash=True):
                if (s.folder/(k+".JPG")).read_bytes()!=ITEMS[k]:
                    s.bad=True
                    return self.send({},400)
                if k==s.conflict:
                    s.calls.append("conflict-"+k)
                    return self.send(BODIES[s.reason],409,s.reason=="cut")
                s.calls.append("modify-"+k)
                s.removed.add(k)
                s.token="t"+str(1+len(s.removed))
                if s.fault=="lost":return
                return self.send(dict(owner="alice",zone=ZONE,asset=k,version="1",trashed=True,
                                      token="bad" if s.fault=="token" else s.token))
        s.bad=True
        return self.send({},400)

    do_GET=do_POST=serve


def product_messages(p,step,first,reason,calls):
    # This fixture leaves exactly the conflicted copy active on repeat;
    # after a fatal conflict its untouched successors are still to download.
    assert first==(step=="first") and not p.stderr
    fatal=first and reason=="other"
    assert p.returncode==int(fatal)
    expected=[b"DEBUG    Authenticating...",b"DEBUG    Checking session token validity",
              b"DEBUG    Checking session token validity",b"DEBUG    Session token is still valid",
              b"DEBUG    Looking up all photos and videos..."]
    if step=="repeat":
        expected.append(b"DEBUG    Verified original already exists")
    if step!="off":
        pending=None
        for event in calls:
            if event in ("libraries","pages"):continue
            action,key=event.split("-",1)
            if action=="media":
                assert pending is None
                pending=key
                expected.extend([b"DEBUG    Downloading original...",b"INFO     Downloaded original"])
                continue
            assert pending==key and action in ("modify","conflict")
            pending=None
            expected.append(b"DEBUG    Requesting soft trash...")
            if action=="modify":
                expected.append(b"INFO     Verified backup and soft trash")
            elif reason=="retry":
                expected.append(b"ERROR    Could not delete backed-up photo. Try again later.")
            elif reason=="other":
                expected.append(b"ERROR    Conflict")
            else:
                expected.append(b"WARNING  Trash unconfirmed. Verify remote state before retrying.")
        assert pending is None and sum(c.startswith("conflict-") for c in calls)==int(first)
    else:
        assert not any(c.startswith(("modify-","conflict-")) for c in calls)
        for event in calls:
            if event.startswith("media-"):
                expected.extend([b"DEBUG    Downloading original...",b"INFO     Downloaded original"])
    if not fatal:expected.append(b"INFO     All photos and videos have been downloaded")
    lines=p.stdout.splitlines(keepends=True)
    assert len(lines)==len(expected)
    for line,message in zip(lines,expected,strict=True):
        stamp=time.strftime("%Y-%m-%d %H:%M:%S",time.strptime(line[:19].decode("ascii"),"%Y-%m-%d %H:%M:%S"))
        assert line==stamp.encode()+b" "+message+b"\n"


def reject_spurious(p,step,first,reason,calls):
    import copy
    lines=p.stdout.splitlines(keepends=True)
    extra=[b"ERROR    Conflict",b"INFO     Verified backup and soft trash",
           b"INFO     All photos and videos have been downloaded",b"WARNING  Trash unconfirmed.",
           b"ERROR    Could not delete backed-up photo. Try again later.",b"DEBUG    Requesting soft trash...",
           b"INFO     Deleted an unrelated file"]
    invalid=[p.stdout+lines[0][:20]+msg+b"\n" for msg in extra]
    invalid.extend([b"".join(lines[:-1]),b"".join(reversed(lines)),p.stdout+lines[-1]])
    for out in invalid:
        bad=copy.copy(p)
        bad.stdout=out
        try:product_messages(bad,step,first,reason,calls)
        except AssertionError:continue
        raise AssertionError("spurious product message accepted")


def verify_messages(binary):
    # Mandatory independent executions, never a source of parity evidence.
    _run(binary,True)


def installed(binary):
    return _run(binary,False)


def _run(binary,product):
    exe=Path(binary).resolve().with_name("ferrylight-download")
    evidence=[]
    with ThreadingHTTPServer(("127.0.0.1",0),Gateway) as s:
        threading.Thread(target=s.serve_forever,daemon=True).start()
        s.origin=f"http://127.0.0.1:{s.server_port}"
        def trial(reason,keys,i,fault=None):
            with tempfile.TemporaryDirectory() as work:
                root=Path(work)
                folder=s.folder=root/"out"
                folder.mkdir(mode=0o700)
                s.marker=secrets.token_hex(24)
                s.keys,s.removed,s.reason,s.token,s.bad,s.fault=keys,set(),reason,"t1",False,fault
                grant=[approval(s.origin,folder,k) for k in keys]
                session=dict(owner="alice",origin=s.origin,expires=int(time.time())+600,trash=grant)
                if fault=="grant":grant[-1]="0"*64
                if fault=="owner":session["owner"]="bob"
                if fault=="reader":del session["trash"]
                if fault=="foreign":(folder/"asset.JPG").write_bytes(b"foreign")
                if fault=="link":(folder/"asset.JPG").symlink_to(root/"session")
                (root/"session").write_text(json.dumps(session))
                (root/"session").chmod(0o600)
                cmd=[exe,"gateway","--allow-loopback","--session","session",*ARGV]
                def scan():return {f.name:f.read_bytes() for f in folder.iterdir() if not f.is_symlink()}
                for step in (("first","repeat") if fault else ("first","repeat","off")):
                    first=step=="first"
                    if step=="off":
                        folder.rename(root/"completed")
                        folder.mkdir(mode=0o700)
                        s.removed=set()
                        s.token="t1"
                        grant[:]=[approval(s.origin,folder,k) for k in keys]
                        (root/"session").write_text(json.dumps(session))
                        cmd=cmd[:-1]
                    before=scan()
                    s.conflict=keys[i] if first and not fault else None
                    s.calls=[]
                    p=subprocess.run(cmd,cwd=root,env=dict(PATH="/usr/bin:/bin",HOME=work,LC_ALL="C.UTF-8",TZ="UTC"),
                            input=json.dumps([["alice",s.origin,s.marker]]).encode(),capture_output=True,timeout=40)
                    assert not s.bad and s.marker.encode() not in p.stdout+p.stderr
                    if fault:
                        if fault in ("lost","token"):
                            assert s.removed=={"asset"} and p.returncode==int(first)
                            assert scan()=={"asset.JPG":ITEMS["asset"]} and s.calls.count("modify-asset")==int(first)
                        else:
                            assert not s.removed and p.returncode==1 and scan()==before and not any("modify-" in c for c in s.calls)
                            if fault=="link":assert (folder/"asset.JPG").is_symlink()
                        continue
                    if product:
                        product_messages(p,step,first,reason,s.calls)
                        reject_spurious(p,step,first,reason,s.calls)
                        continue
                    row=dict(before={k:digest(v) for k,v in before.items()},reason=reason,size=len(keys),position=i,
                             step=step,body=digest(BODIES[reason]),status=p.returncode,
                             signal=max(0,-p.returncode),stdout=digest(p.stdout),stderr=digest(p.stderr),
                             writes=sorted(s.removed),files={k:digest(v) for k,v in scan().items()},
                             requests=[409 if c.startswith("conflict-") else 200 for c in s.calls if c.startswith(("conflict-","modify-"))])
                    evidence.append(capture(row,p,s.calls,cmd[5:]))
                    print("gateway",reason,len(keys),i,step,p.returncode,s.calls,len(p.stderr),flush=True)
        for reason,_,keys,i in cases():trial(reason,keys,i)
        if product:
            s.shutdown()
            return
        for fault in ("reader","grant","owner","foreign","link","live","cut-page","bytes","lost","token"):
            trial("retry",["asset"],0,fault)
            print("guard",fault,flush=True)
        s.shutdown()
    return evidence
