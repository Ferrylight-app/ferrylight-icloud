"""Real sockets and subprocesses. No external service or credentials."""
import contextlib
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

secret = os.getenv("FL_FIRST", uuid.uuid4().hex)
second = os.getenv("FL_SECOND", uuid.uuid4().hex)
blob = bytes(range(256)) * 65
JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAgAAAQABAAD//gAQTGF2YzYzLjI0LjEwMAD/2wBDAAgEBAQEBAUFBQUFBQYGBgYGBgYGBgYG"
    "BgYHBwcICAgHBwcGBgcHCAgICAkJCQgICAgJCQoKCgwMCwsODg4RERT/xABLAAEBAAAAAAAAAAAAAAAAAAAABgEB"
    "AAAAAAAAAAAAAAAAAAAABhABAAAAAAAAAAAAAAAAAAAAABEBAAAAAAAAAAAAAAAAAAAAAP/AABEIABAAEAMBIgAC"
    "EQADEQD/2gAMAwEAAhEDEQA/AIsAUCX/2Q=="
)
calls = []
mode = "ok"
segment_limit=9000


third=uuid.uuid4().hex

def probes():
    origin=f"http://127.0.0.1:{server.server_port}"
    return json.dumps([["alice",origin,secret],["bob",origin,second],["carol",origin,third]])


def launch(cmd):
    # Keep the synthetic markers out of files and command-line arguments.
    proc=subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proc.stdin.write(probes().encode())
    proc.stdin.close()
    proc.stdin=None
    return proc


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body=b"", **headers):
        if isinstance(body, dict):
            profile = {"Bearer "+second:"bob","Bearer "+third:"carol"}.get(self.headers.get("Authorization"),"alice")
            body = json.dumps(dict(owner=profile, **body)).encode()
        self.send_response(code)
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):
        token = self.headers.get("Authorization")
        calls.append((self.path, token, self.headers.get("Range")))
        global blob
        if hasattr(self.server,"paired") and not self.path.startswith("/media?"):
            return self.server.paired(self)
        if mode=="study":
            from automation_study import OWNERS,picture
            idx=[secret,second,third].index(token.removeprefix("Bearer "))
            s=self.server
            if self.path=="/libraries":
                s.timing.append(time.monotonic_ns())
                s.serial+=1
                if idx==1 and s.denied:
                    s.sequence.append("bob/403")
                    return self.send(403)
                s.sequence.append(OWNERS[idx]+"/validate")
            blob=picture(idx)
            if self.path.startswith("/media?"):
                from urllib.parse import parse_qs
                item=parse_qs(self.path.split("?")[1])["id"][0]
                if not self.headers.get("Range")=="bytes=0-0":
                    s.sequence.append(OWNERS[idx]+"/"+item)
                if item in ("second","third"):
                    blob=picture(3 if item=="second" else 4)
        if mode=="middle_denied" and token=="Bearer "+second:
            return self.send(403,second.encode())
        if mode == "timeout":
            time.sleep(0.6)
            return
        if mode == "expire":
            return self.send(421, secret.encode())
        if mode == "busy" or (mode == "retry" and len(calls) == 1):
            return self.send(503, secret.encode())
        if mode == "big":
            return self.send(200, b"x" * 1100000)
        if mode == "unknown":
            return self.send(499, secret.encode(), X_Secret=secret)
        if mode == "escaped":
            return self.send(200, json.dumps({"owner":"alice","libraries":[{"zone":secret,"indexed":True}]}).replace(
                secret,"".join("\\u%04x" % ord(c) for c in secret)).encode())
        if mode == "reflection":
            return self.send(200, {"libraries": [{"zone": secret, "indexed": True}]})
        if mode == "wrong":
            return self.send(200, b'{"owner":"bob","libraries":[]}')
        if mode=="secondary" and self.path=="/libraries":
            return self.send(200,{"libraries":[dict(zone="SharedSync",indexed=True)]})
        if mode=="secondary" and self.path.startswith("/pages?zone=SharedSync"):
            return self.send(200,dict(zone="SharedSync",status=200,changes=[],token="v1",
                                      albums=[dict(id="album",kind="album",name="Park",members=[])]))
        zone="SharedSync-one" if mode=="matrix" and getattr(self.server,"matrix_shared",False) else "PrimarySync"
        if self.path == "/libraries":
            return self.send(200, {"libraries": [{"zone": zone, "indexed": mode != "indexing"}]})
        if self.path.startswith("/pages?zone="+zone):
            more = self.path.endswith("&cursor=second")
            item = dict(id="asset", kind="image", asset={"assetDate": {"value": 500}},
                        master={"resOriginalRes": {"value": dict(size=len(blob), sha256=hashlib.sha256(blob).hexdigest())}})
            if mode in ("study","matrix"): item["asset"]["assetDate"]["value"]=1700000000000
            if mode=="matrix":
                item["master"]["filenameEnc"]={"type":"STRING","value":"asset.JPG"}
            if mode=="named-jpeg":
                item["master"]["filenameEnc"]={"type":"STRING","value":"Photo.JpEg"}
            if mode=="matrix-unicode":
                item["asset"]["assetDate"]["value"]=1700000000000
                item["master"]["filenameEnc"]={"type":"STRING","value":"café.JPG"}
            page = dict(zone=zone, status=200, changes=[] if more else [item])
            if mode=="study" and not more and not self.server.multi and (self.server.expanded or self.server.serial>=2):
                new=dict(item,id="second",master={"resOriginalRes":{"value":dict(size=len(blob),sha256=hashlib.sha256(picture(3)).hexdigest())}})
                page["changes"].append(new)
                if self.server.expanded==2:
                    page["changes"].append(dict(item,id="third",master={"resOriginalRes":{"value":dict(size=len(blob),sha256=hashlib.sha256(picture(4)).hexdigest())}}))
            if "&base=" in self.path:
                base=self.path.split("&base=",1)[1].split("&")[0]
                assert base.startswith("t") and base[1:].isdigit()
                page.update(base=base,changes=[new] if mode=="study" and not more and not self.server.multi and self.server.serial==2 else [])
                if more:
                    page.update(cursor="second",token="t"+str(int(base[1:])+1))
                else:
                    page.update(next="second")
                return self.send(200,page)
            if mode=="jpeg-library" and not more:
                item["master"]["resOriginalFileType"]={"value":"public.jpeg"}
                page["albums"]=[dict(id="album",kind="album",name="Trip",members=["asset"])]
            if mode=="subset" and not more:
                page["changes"].append(dict(item,id="second"))
                page["albums"]=[dict(id="album",kind="album",name="Park",members=["second"])]
            if mode in ("matrix-unicode","matrix") and not more:
                page["changes"].append(dict(item,id="second",master=dict(item["master"],filenameEnc={"type":"STRING","value":"second.JPG"})))
            if mode=="two" and not more:
                page["changes"].append(dict(item,id="second"))
            if mode == "video":
                item["kind"]="video"
            if mode=="screen":
                item["asset"]["assetSubtypeV2"]={"value":"3"}
            if mode == "raw":
                item["master"]["resOriginalAltRes"] = item["master"]["resOriginalRes"]
                item["master"]["resOriginalAltFileType"]={"value":"public.camera-raw-image"}
            if mode == "live" and not more:
                item["master"]["resOriginalFileType"]={"value":"public.heic"}
                item["master"]["resOriginalVidComplRes"] = item["master"]["resOriginalRes"]
                item["master"]["resVidMedRes"] = item["master"]["resOriginalRes"]
                page["albums"] = [dict(id="album", kind="album", name="Trip", members=["asset"])]
            if more:
                page.update(cursor="second", token="t1")
            else:
                page.update(next="second")
            return self.send(200, page)
        if self.path.startswith("/media?"):
            if mode=="matrix" and self.server.counter:
                self.server.counter.hold()
            if mode == "second_unavailable" and token == "Bearer " + second:
                return self.send(503)
            destinations = {
                "external":"https://example.invalid/data", "private":"http://10.1.1.1/steal",
                "scheme":"//localhost/steal", "encoded":"/public/%2e%2e", "loop":"/public/data",
                "query":"/public/file?token=" + secret, "echo":"/public/" + secret,
            }
            if mode in destinations:
                return self.send(302, Location=destinations[mode])
            if mode == "unsafe":
                return self.send(302, Location=f"http://127.0.0.1:{server.server_port}/steal")
            if mode == "redirect":
                return self.send(307, Location="/public/data")
            if mode == "cut" and sum(p.startswith("/media?") for p, *_ in calls) == 1:
                return self.send(200, blob[:5], Content_Length=str(len(blob)))
            if self.headers["Range"]=="bytes=0-0":
                if mode=="probe-short":
                    return self.send(206,b"",Content_Range=f"bytes 0-0/{len(blob)}")
                if mode=="probe-ignored":
                    return self.send(200,blob)
                total=len(blob)+int(mode=="probe-wrong")
                return self.send(206,blob[:1],Content_Range=f"bytes 0-0/{total}")
            start = int(self.headers["Range"][6:-1])
            if mode == "interrupt" and start:
                return self.send(503)
            if segment_limit is None:
                assert start==0
                return self.send(200,blob,Content_Length=str(len(blob)))
            end = min(len(blob), start + segment_limit)
            value = f"bytes {start}-{end-1}/{len(blob)}"
            if mode == "range":
                value = "bytes 5-9/10"
            body = b"x" * (end-start) if mode == "bad" else blob[start:end]
            return self.send(206, body, Content_Range=value)
        if self.path == "/public/data" and mode == "loop":
            return self.send(307, Location="/public/data")
        if self.path == "/public/data":
            return self.send(200, blob)
        self.send(403)


@contextlib.contextmanager
def run(exercise=False):
    global server, mode, blob
    mode = "ok"
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        try:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                session = root / "session"
                target = root / "asset.original"

                def provision(ttl=600):
                    session.write_text(json.dumps(dict(owner="alice", origin=f"http://127.0.0.1:{server.server_port}",
                                                       expires=int(time.time()) + ttl)))
                    session.chmod(0o600)

                def cli(*args, user="alice", code=0):
                    calls.clear()
                    cmd = [sys.argv[1], "--session", str(session), "-u", user, "--allow-loopback", *args]
                    result = subprocess.run(cmd, input=probes(), capture_output=True, text=True, timeout=90 if mode=="indexing" else 6)
                    assert all(s not in result.stderr + result.stdout for s in (secret,second))
                    assert all(secret not in p and second not in p for p, *_ in calls)
                    expected = second if user == "bob" else secret
                    assert result.returncode == code, (mode, code, result.returncode, result.stderr)
                    assert all(t == (None if p.startswith("/public/") else "Bearer " + expected) for p,t,_ in calls)
                    if not code:
                        from option_runs import observed
                        assert result.stderr in ("","Missing\n"),args
                        if mode=="indexing":
                            assert result.stdout=="Indexing (15 checks). List may be partial.\n"
                        elif not set(args).intersection({"--list-libraries","--list-albums","-l","--only-print-filenames"}):
                            assert not result.stdout
                        observed(cmd[1:])
                    return result.stdout

                provision()
                if not exercise:
                    yield tmp
                    return
                from option_runs import observed
                for flag,prefix in [("--help","ferrylight-fetch -u OWNER"),("--version","ferrylight-fetch 0.1.0\n")]:
                    p=subprocess.run([sys.argv[1],flag],stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=5)
                    assert p.returncode==0 and not p.stderr and p.stdout.startswith(prefix)
                    assert not calls and not target.exists()
                    observed([flag])
                assert secret not in session.read_text() and second not in session.read_text()
                probe=json.loads(probes())[0]
                cmd=[sys.argv[1],"--allow-loopback","-u","alice","--session",str(session),"--list-libraries"]
                for bad in ["","[]" ,"x"*65537,json.dumps([probe,probe]),json.dumps([["alice","http://127.0.0.1:1024",secret]])]:
                    refused=subprocess.run(cmd,input=bad,text=True,capture_output=True,timeout=6)
                    assert refused.returncode==1 and not refused.stdout and secret not in refused.stderr and not calls
                # Reuse is limited to serial probes for one account. No
                # session borrowing, logout, or cross-profile destinations.
                base=[sys.argv[1],"--allow-loopback","--session",str(session)]
                for tail in (["--logout"],["--list-libraries"],["--auth-only","--session",str(session)]):
                    p=subprocess.run(base+["-u","alice","--auth-only","-u","alice",*tail],
                                     input=probes(),capture_output=True,text=True,timeout=10)
                    assert p.returncode==2 and not calls and session.exists()
                for user in ("alice","bob"):
                    p=subprocess.run(base+["-u",user,"--auth-only"]*3,input=probes(),capture_output=True,text=True,timeout=10)
                    assert p.returncode==int(user!="alice") and len(calls)==(3 if user=="alice" else 0)
                    assert all(token=="Bearer "+secret for _,token,_ in calls)
                    calls.clear()
                from xml.etree import ElementTree
                original=blob
                blob=JPEG
                mode="named-jpeg"
                for i,raw in enumerate((JPEG,JPEG[:2]+JPEG[20:],JPEG[:14]+b"\x00\x48\x00\x48"+JPEG[18:])):
                    blob=raw
                    folder=root/f"named{i}"
                    folder.mkdir(mode=0o700)
                    options=["-d",str(folder),"--folder-structure","none","--set-exif-datetime"]
                    photo=folder/"Photo.JpEg"
                    cli(*options,"--dry-run")
                    assert not list(folder.iterdir())
                    cli(*options)
                    content=photo.read_bytes()
                    assert content.count(b"1970:01:01 00:00:00")==3
                    assert not (folder/"Photo.JpEg.dated.jpg").exists()
                    if i==2: assert content[:20]==raw[:20]  # preserve non-neutral JFIF
                    cli(*options)
                    assert not any(p.startswith("/media?") for p,*_ in calls) and photo.read_bytes()==content
                    for changed in (content.replace(b"1970:",b"1971:",1),content[:-2]+b"xx",b"unrelated"):
                        photo.write_bytes(changed)
                        cli(*options,code=1)
                        assert photo.read_bytes()==changed and not any(p.startswith("/media?") for p,*_ in calls)
                    photo.write_bytes(raw)
                    cli(*options)
                    assert photo.read_bytes()==raw
                mode="ok"
                blob=JPEG
                dates=root/"dated"
                dates.mkdir()
                args=["-d",str(dates),"--set-exif-datetime"]
                cli(*args,"--xmp-sidecar-only",code=2)
                assert not calls
                cli(*args,"--dry-run")
                assert not list(dates.iterdir())
                cli(*args)
                photo=dates/"asset.original"
                result=dates/"asset.original.dated.jpg"
                assert photo.read_bytes()==blob
                dated=result.read_bytes()
                start=dated.index(b"Exif\0\0")
                assert dated[start-4:start-2]==b"\xff\xe1"
                end=start-2+int.from_bytes(dated[start-2:start],"big")
                assert dated[:start-4]+dated[end:]==blob
                assert b"1970:01:01 00:00:00" in dated[start:end]
                cli(*args)
                assert not any(p.startswith("/media?") for p,*_ in calls)
                result.write_bytes(b"edited")
                cli(*args,code=1)
                assert result.read_bytes()==b"edited" and photo.read_bytes()==blob
                for i,invalid in enumerate([dated,blob[:8]+blob[-2:],blob[:-2]]):
                    fail=root/("invalid"+str(i))
                    fail.mkdir()
                    blob=invalid
                    cli("-d",str(fail),"--set-exif-datetime",code=1)
                    assert (fail/"asset.original").read_bytes()==blob
                    assert not (fail/"asset.original.dated.jpg").exists()
                blob=original
                print("PASS verified JPEG date derivative, conflicts and restart")
                for flag, skip, state, filename in [
                    ("--live-photo-directory","--skip-live-photos","live","asset.live-original"),
                    ("--video-directory","--skip-videos","video","asset.original"),
                    ("--screenshot-directory","--skip-screenshots","screen","asset.original"),
                ]:
                    main, route = root/(state+"-main"), root/state
                    main.mkdir(mode=0o700)
                    route.mkdir(mode=0o700)
                    mode=state
                    flags=["-d",str(main),flag,str(route)]
                    cli(*flags,skip,code=2)
                    assert not calls
                    cli(*flags,"--dry-run")
                    assert not list(main.iterdir()) and not list(route.iterdir())
                    cli(*flags)
                    assert (route/filename).read_bytes()==blob and not (main/filename).exists()
                    cli(*flags)
                    assert not any(p.startswith("/media?") for p,*_ in calls)
                    if state=="live":
                        assert (main/"asset.original").read_bytes()==blob
                mode="live"
                output=root/"xmp"
                output.mkdir(mode=0o700)
                flags=["-d",str(output),"--xmp-sidecar-only"]
                for conflict in [["--only-print-filenames"],["--until-found","1"]]:
                    cli(*flags,*conflict,code=2)
                    assert not calls
                cli(*flags)
                sidecar=output/"asset.original.xmp"
                ElementTree.parse(sidecar)
                assert not any(p.startswith("/media?") for p,*_ in calls)
                assert not (output/"asset.original").exists() and not (output/"asset.live-original").exists()
                cli("-d",str(output),"--xmp-sidecar")
                assert (output/"asset.original").read_bytes()==blob
                sidecar.write_bytes(b"edited")
                cli(*flags,code=1)
                assert sidecar.read_bytes()==b"edited"
                output=root/"tmp-suffix"
                output.mkdir(mode=0o700)
                mode="interrupt"
                flags=["-d",str(output),"--temp-suffix"]
                for value in [".jpg","../tmp","tmp",".xmp",""]:
                    cli(*flags,value,code=2)
                    assert not calls
                for suffix in [".tmp",".temp",".downloading",".incomplete",".crdownload"]:
                    mode="interrupt"
                    folder=output/suffix[1:]
                    folder.mkdir(mode=0o700)
                    args=["-d",str(folder),"--temp-suffix",suffix]
                    cli(*args,code=1)
                    saved,=folder.glob("ferrylight-*"+suffix)
                    mode="ok"
                    cli(*args)
                    assert not saved.exists() and (folder/"asset.original").read_bytes()==blob
                    assert [r for p,t,r in calls if r]==["bytes=9000-"]
                print("PASS routed directories, XMP-only, verified sidecars and custom resume suffix")
                mode="live"
                output=root/"calendar"
                output.mkdir()
                flags=["-d",str(output),"--folder-structure","{:%Y/%m/%d}"]
                for policy,name in [("suffix","asset_HEVC.MOV"),("original","asset.MOV")]:
                    paths=cli(*flags,"--live-photo-mov-filename-policy",policy,"--only-print-filenames")
                    assert paths.splitlines()==[str(output/"1970/01/01"/file) for file in ("asset.original",name)]
                assert not list(output.iterdir())
                (output/"1970").symlink_to(root)
                cli(*flags,code=1)
                assert not (root/"01").exists()
                (output/"1970").unlink()
                cli(*flags,"--live-photo-mov-filename-policy","suffix")
                assert (output/"1970/01/01/asset_HEVC.MOV").read_bytes()==blob
                mode="raw"
                for policy,extension in [("original","alternative"),("alternative","original"),("as-is","original")]:
                    assert cli("-d",str(output),"--align-raw",policy,"--only-print-filenames").strip()==str(output/("asset."+extension))
                for flag in ["--align-raw","--folder-structure","--live-photo-mov-filename-policy"]:
                    cli("-d",tmp,flag,"../escape",code=2)
                    assert not calls
                print("PASS capture date routing, symlink rejection, Live naming and RAW selection")
                mode="ok"
                args = ["-d", tmp]
                cli(*args,"--watch-with-interval","-1",code=2)
                assert not calls
                cli("--list-libraries","--watch-with-interval","1",code=2)
                assert not calls
                assert cli("--list-libraries","--watch-with-interval","0")=="PrimarySync\n"
                cli(*args,"--watch-with-interval","0","--dry-run")
                assert len(calls)==3
                if sys.platform=="linux":
                    watch=[sys.argv[1],"--session",str(session),"-u","alice","--allow-loopback",*args,
                           "--watch-with-interval","1","--dry-run"]
                    for state in ("ok","timeout"):
                        mode=state
                        calls.clear()
                        proc=launch(watch)
                        try:
                            end=time.monotonic()+8
                            expected=6 if state=="ok" else 1
                            while len(calls)<expected and proc.poll() is None and time.monotonic()<end:
                                time.sleep(.02)
                            assert len(calls)==expected
                            proc.terminate()
                            out,err=proc.communicate(timeout=2)
                            assert proc.returncode==-15 and not out and not err
                        finally:
                            if proc.poll() is None:
                                proc.kill()
                                proc.wait()
                        assert not target.exists() and session.exists()
                    mode="ok"
                    cli("--auth-only")
                    print("PASS watch interval, fresh sessions and cancellation during HTTP and sleep")
                mode = "indexing"
                cli(*args, code=1)
                cli(*args, "--ignore-indexing-state", "--dry-run")
                mode = "live"
                assert cli("-l") == "Albums:\nTrip\n"
                assert cli(*args, "-a", "Trip", "--album", "Trip", "--only-print-filenames").splitlines() == [
                    str(target), str(root / "asset.live-original")]
                assert cli(*args,"--live-photo-size","original","--threads-num","3","--no-progress-bar",
                           "--only-print-filenames").splitlines()==[str(target),str(root/"asset.live-original")]
                assert not cli(*args, "--skip-photos", "--only-print-filenames")
                mode="video"
                assert not cli(*args,"--skip-videos","--only-print-filenames")
                mode="live"
                assert not cli(*args, "--recent", "0", "--only-print-filenames")
                assert not cli(*args, "--size", "thumb", "--force-size", "--skip-live-photos", "--only-print-filenames")
                assert cli(*args, "--size=thumb", "--size", "ORIGINAL", "--skip-live-photos",
                           "--only-print-filenames") == str(target) + "\n"
                assert not target.exists()
                mode = "ok"
                assert cli("--list-libraries") == "PrimarySync\n"
                assert cli("-l") == "Albums:\n\n"
                cli(*args, "--dry-run")
                assert not target.exists() and len(calls) == 3
                cli(*args)
                assert target.read_bytes() == blob and [r for p,t,r in calls if r] == ["bytes=0-", "bytes=9000-"]
                cli(*args)
                assert len(calls) == 3
                assert not cli(*args, "--only-print-filenames")
                mode="two"
                assert cli(*args,"--only-print-filenames")==str(root/"second.original")+"\n"
                assert not cli(*args,"--until-found","1","--only-print-filenames")
                assert not any(p.startswith("/media?") for p,*_ in calls)
                mode="ok"
                session.write_text(json.dumps(dict(owner="bob", origin=f"http://127.0.0.1:{server.server_port}",
                                                   expires=int(time.time())+600)))
                cli(*args, user="bob", code=1)
                assert all(not path.startswith("/media") for path, *_ in calls)
                other = root / "other"
                other.mkdir()
                cli("-d", str(other), user="bob")
                assert (other / target.name).read_bytes() == blob and target.read_bytes() == blob
                attr="user.ferrylight.scope"
                scope=os.getxattr(other,attr)
                assert len(scope)==32 and scope!=os.getxattr(root,attr)
                (other/"ferrylight.scope").write_bytes(b"x"*32)
                cli("-d",str(other),user="bob",code=1)
                (other/"ferrylight.scope").unlink()
                for bad in (b"",b"x"*31,b"x"*33):
                    os.setxattr(other,attr,bad)
                    cli("-d",str(other),user="bob",code=1)
                    assert os.getxattr(other,attr)==bad
                os.setxattr(other,attr,scope)
                legacy=root/"legacy"
                legacy.mkdir(mode=0o700)
                (legacy/"ferrylight.scope").write_bytes(scope)
                cli("-d",str(legacy),user="bob")
                assert (legacy/target.name).read_bytes()==blob
                assert (legacy/"ferrylight.scope").read_bytes()==scope
                provision()
                target.write_bytes(b"occupied")
                cli(*args, code=1)
                assert target.read_bytes() == b"occupied"
                target.unlink()
                mode = "interrupt"
                cli(*args, "--resume", code=1)
                saved, = root.glob("ferrylight-*.part")
                assert not target.exists() and saved.read_bytes().endswith(blob[:9000])
                mode = "ok"
                cli(*args, "--resume")
                assert [r for p,t,r in calls if r] == ["bytes=9000-"]
                assert target.read_bytes() == blob and not saved.exists()
                target.unlink()
                saved.symlink_to(session)
                cli(*args, "--resume", code=1)
                assert session.exists() and not target.exists()
                saved.unlink()
                saved.write_bytes(b"corrupt")
                cli(*args, "--resume", code=1)
                assert not target.exists() and saved.read_bytes() == b"corrupt"
                saved.unlink()
                for mode in ("redirect", "cut", "retry"):
                    cli(*args)
                    assert target.read_bytes() == blob
                    target.unlink()
                for mode in ("bad", "range", "unsafe", "big", "wrong", "busy", "timeout"):
                    cli(*args, "--timeout-ms", "150" if mode == "timeout" else "2000", code=1)
                    assert not target.exists() and all(p != "/steal" for p, *_ in calls)
                    if mode == "busy":
                        assert len(calls) == 3
                mode = "ok"
                cli(*args, user="bob", code=1)
                assert not calls and session.exists()
                cli(*args, "--size", "unknown", code=2)
                assert not calls
                for mode in ("external", "private", "scheme", "encoded", "loop", "query", "echo"):
                    cli(*args, code=1)
                    assert len(calls) == (5 if mode == "loop" else 4) and not target.exists()
                for mode in ("unknown","escaped"):
                    cli("--list-libraries",code=1)
                mode = "ok"
                cli("-d",str(root / secret),code=1)
                (root / secret).mkdir()
                cli("-d",str(root / secret),"--only-print-filenames",code=1)
                assert not calls
                cli("-d",str(root / secret),code=1)
                assert not calls and not list((root / secret).iterdir())
                mode = "reflection"
                cli("--list-libraries", code=1)
                mode = "ok"
                session.chmod(0o644)
                cli("--auth-only", code=1)
                assert not calls
                session.chmod(0o600)
                mode = "expire"
                cli("--auth-only", code=1)
                assert not session.exists()
                provision(-1)
                cli("--auth-only", code=1)
                assert not calls and not session.exists()
                provision()
                cli("--logout")
                assert not calls and not session.exists()
                assert all(secret.encode() not in p.read_bytes() and second.encode() not in p.read_bytes()
                           for p in root.rglob("*") if p.is_file())
                print("PASS network isolation, redirect policy, diagnostic and disk sentinels")
                yield tmp
        finally:
            server.shutdown()

if __name__ == "__main__":
    with run(True):
        print("PASS network CLI, restart, ranges, integrity, isolation, redaction, expiry, logout and limits")
