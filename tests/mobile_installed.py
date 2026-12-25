"""Fresh installed CLI observers. No private client is needed for this half."""
import json
import os
import pty
import secrets
import select
import subprocess
import tempfile
import termios
import time
from pathlib import Path
from mobile_dataset import CASES, media, EPOCH, dataset, digest, picture, sha


def probe(exe, ca, port, user, password, start, observe, confidential):
    traces = {}
    env = dict(os.environ, PATH="/nonexistent")
    for name,args in CASES.items():
        state = {}
        model = dataset(name)
        profile = secrets.token_hex(16)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            folder=root/"media"
            folder.mkdir(mode=0o700)
            filename,payload=media(name)
            source=folder/filename
            source.write_bytes(payload)
            (folder/"capture-epoch").write_text(str(EPOCH))
            for path in folder.iterdir():
                os.utime(path,(EPOCH,EPOCH))
            def files():
                return {p.relative_to(root).as_posix():sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}
            initial=files()
            prefix=[exe,"--mobile","--local-ca",ca,"--port",str(port)]
            suffix=["--profile",profile]
            launches=[]
            def record(words):
                public=[("_" if str(word) in {str(ca),str(port),profile} else str(word)) for word in words[1:]]
                launches.append(public)
            def invoke(words, data=b"", cwd=root):
                record(prefix+words+suffix)
                result=subprocess.run(prefix+words+suffix,env=env,cwd=cwd,input=data,capture_output=True,timeout=30)
                confidential(result.stdout+result.stderr)
                return result
            active=name not in ("help","pipeline")
            if active:
                start(None,None)
                absent=invoke(["session","status"])
                assert absent.returncode==1 and not absent.stderr and not observe()
                assert json.loads(absent.stdout)["stage"]=="vault"
                confidential(absent.stdout)
            if active and name!="terminal":
                start(None,None)
                before=invoke(["session","login"],(user+"\n"+password+"\n").encode())
                assert before.returncode==0 and not before.stderr and json.loads(before.stdout)["authenticated"]
                confidential(before.stdout)
            if name=="transport":
                for http,code,status,reason in ((421,4,"reauth_required","session rejected"),
                                                (429,5,"network","CloudKit (HTTP 429)"),
                                                (503,5,"network","CloudKit (HTTP 503)")):
                    start(dict(model,fault=str(http)),{})
                    failure=invoke(["contract-check","--session",profile,"--compat-json"])
                    confidential(failure.stdout+failure.stderr)
                    assert failure.returncode==code and not failure.stderr
                    assert json.loads(failure.stdout)==dict(status=status,exitCode=code,step="index",reason=reason,shape=[
                        "validate HTTP 200","validate dsInfo.dsid: string","validate webservices.ckdatabasews.url: string",
                        "validate webservices.photosupload.url: string"])
                    assert [(row[2].rsplit("/",1)[1],row[3]) for row in observe()]==[("validate",200),("query",http)]
                    assert files()==initial
            if name in ("albums","people"):
                for fault in (["absent","denied","foreign","wrong-id","ambiguous"] if name=="albums" else ["absent"]):
                    start(dict(model,fault=fault),{})
                    bad=invoke(args)
                    confidential(bad.stdout+bad.stderr)
                    assert bad.returncode==1 and not bad.stderr and not json.loads(bad.stdout)["ok"]
                    assert observe()[-1][2].endswith("/zones/list" if fault=="absent" else "/records/lookup")
                    assert files()==initial
            start(model,state)
            launches.clear()
            if not active:
                record([exe,"--mobile",*args])
                p=subprocess.run([exe,"--mobile",*args],env=env,input=b"WRITE\n" if name=="pipeline" else b"",
                                 cwd=root,capture_output=True,timeout=10)
            elif name=="terminal":
                record(prefix+args+suffix)
                master,slave=pty.openpty()
                assert termios.tcgetattr(slave)[3]&termios.ECHO
                try:
                    with subprocess.Popen(prefix+args+suffix,env=env,cwd=root,stdin=slave,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
                        err=b""
                        try:
                            for prompt,value in [(b"Apple ID: ",user),(b"Password: ",password)]:
                                assert select.select([child.stderr],[],[],15)[0]
                                block=os.read(child.stderr.fileno(),256)
                                while not block.endswith(b": "):
                                    assert block and len(block)<256 and select.select([child.stderr],[],[],15)[0]
                                    block+=os.read(child.stderr.fileno(),256)
                                confidential(block)
                                assert block.lstrip(b"\n")==prompt and not termios.tcgetattr(slave)[3]&termios.ECHO
                                err+=block
                                os.write(master,value.encode()+b"\n")
                            out,rest=child.communicate(timeout=20)
                            confidential(out+err+rest)
                            assert termios.tcgetattr(slave)[3]&termios.ECHO and rest==b"\n"
                            p=subprocess.CompletedProcess(child.args,child.returncode,out,err+rest)
                        finally:
                            if child.poll() is None:
                                child.kill()
                finally:
                    os.close(master)
                    os.close(slave)
                restored=invoke(["session","status"])
                assert not restored.returncode and not restored.stderr and json.loads(restored.stdout)["authenticated"]
            elif name=="late-video":
                job="af529923-3683-8124-a38e-b823ee037231"
                sent=invoke(["live-check","--write",filename,job,sha(payload),"--confirm-write"],cwd=folder)
                assert sent.returncode==0 and not sent.stderr
                confidential(sent.stdout)
                uploaded=json.loads(sent.stdout)
                assert uploaded["asset"]=="up" and uploaded["master"]=="um" and not uploaded["duplicate"]
                assert uploaded["bytes"]==len(payload) and state==dict(transfers=[sha(payload)],commits=1)
                began=time.monotonic()
                p=invoke(["live-check","--observe-location",job])
                assert p.returncode==0 and time.monotonic()-began>=10
                late=json.loads(p.stdout)
                assert late["locationPolls"]==1 and late["hasLocation"] and late["captureTimeMs"]==1000*EPOCH
                clean=invoke(["live-check","--observe-cleanup",job])
                assert clean.returncode==0 and not clean.stderr and json.loads(clean.stdout)["stage"]=="cleanup-observed"
                confidential(clean.stdout)
                assert state==dict(transfers=[sha(payload)],commits=1,located=True,removed=True)
                p.stdout=sent.stdout+p.stdout+clean.stdout
            elif name=="write-metadata":
                marker=folder/"capture-epoch"
                marker.write_text(str(EPOCH+1))
                bad=invoke(args,b"WRITE\n")
                assert bad.returncode==1 and not bad.stderr and not state and json.loads(bad.stdout)["stage"]=="audit"
                assert len(observe())==1 and observe()[0][2].endswith("/validate")
                marker.write_text(str(EPOCH))
                os.utime(marker,(EPOCH,EPOCH))
                start(model,state)
                launches.clear()
                p=invoke(args,b"WRITE\n")
                job=json.loads(p.stdout)["auditJob"]
                assert p.returncode==0 and json.loads(p.stdout)["captureTimeMs"]==1000*EPOCH
                clean=invoke(["live-check","--observe-cleanup",job])
                assert clean.returncode==0 and not clean.stderr and json.loads(clean.stdout)["stage"]=="cleanup-observed"
                assert state==dict(transfers=[sha(picture())]*2,commits=2,removed=True)
            else:
                p=invoke(["contract-check","--session",profile,"--compat-json"] if name in ("shape","transport","cut") else args)
            confidential(p.stdout+p.stderr)
            assert all(x.encode() not in p.stdout+p.stderr for x in (user,password,profile))
            assert files()==initial
            assert p.returncode=={"shape":3,"cut":5,"transport":5,"pipeline":2}.get(name,0),(name,p.returncode)
            if active:
                lines=p.stdout.splitlines(keepends=True)
                assert len(lines)==(3 if name=="late-video" else 1)
                for line in lines:
                    assert line==(json.dumps(json.loads(line),separators=(",",":"),sort_keys=name not in ("shape","transport","cut"))+"\n").encode()
                result=json.loads(lines[0])
                if name in ("albums","people"):
                    assert result["zones"]==dict(private=1,shared=0)
                    assert result["fieldTypes"]["CPLAsset.masterRef.target.CPLMaster"]==1
                    assert result["fieldTypes"]["records.CPLMaster"]==1
                if name=="storage":
                    assert result["verifiedEndpoints"]==2 and result["used"]==42 and result["familyBytes"]==[42]
                    assert result["total"]==1000000 and result["free"]==999958 and result["categoryBytes"]==[42]
                    assert all(result[k] is False for k in ("full","almostFull","overQuota"))
                elif name=="albums":
                    assert state==dict(missing=1) and result["outsideIndexSample"]=="missing"
                    assert result["albums"]=={"album":["first","missing"]}
                    assert result["visibility"]=={"album":dict(indexed=1,outsideIndex=1)}
                    assert result["fieldTypes"]["CPLContainerRelation.itemId.string"]==2
                elif name=="people":
                    assert result["fieldTypes"]["CPLPerson.manualSortOrder.wire.INT64"]==1
                    assert result["fieldTypes"]["CPLFaceCrop.personRef.wire.REFERENCE"]==1
                    assert result["fieldTypes"]["CPLFaceCrop.personRef.target.CPLPerson"]==1
                    assert result["people"]=={"person":["crop"]}
                    assert result["fieldTypes"]["CPLFaceCrop.personRef.object"]==1
                elif name=="summary":
                    assert result["snapshot"]==3 and result["thumbnail"]==dict(bytes=len(picture()),sha256=sha(picture()))
                    assert result["indexSummary"]==dict(pages=3,requests=6,duplicateIds=2,images=3,videos=0,live=0,heic=0,missingFingerprint=3)
                    assert result["albumCount"]==1 and result["albumSummary"]==dict(folders=0,members=2,indexed=1)
                    assert result["changes"]=={} and result["reset"] is False
                elif name=="write-metadata":
                    assert result["stage"]=="duplicate-verified" and result["hasLocation"] is True
                    assert result["duplicate"] is True and result["bytes"]==len(payload)
                elif name=="terminal":
                    assert result["authenticated"] is True and result["stage"]=="login"
                elif name in ("shape","transport","cut"):
                    assert result["exitCode"]==p.returncode and result["step"]=="index"
                    assert result["status"]==("contract_broken" if name=="shape" else "network")
                    assert result["reason"]=={"shape":"CloudKit records are missing","transport":"CloudKit (HTTP 503)",
                                              "cut":"network: EOFException"}[name]
                    assert list(result)==["status","exitCode","step","reason","shape"]
                    expected=["validate HTTP 200","validate dsInfo.dsid: string","validate webservices.ckdatabasews.url: string",
                              "validate webservices.photosupload.url: string"]
                    assert result["shape"]==(["records/query records: string"] if name=="shape" else [])+expected
                if name!="terminal":
                    assert not p.stderr
            trace=observe()
            assert bool(trace)==active
            receipt=digest(launches)
            if active:
                start(None,None)
                assert invoke(["session","logout"]).returncode==0
                cleared=invoke(["session","status"])
                assert cleared.returncode==1 and json.loads(cleared.stdout)["stage"]=="vault" and not observe()
                confidential(cleared.stdout+cleared.stderr)
            traces[name]=dict(command=receipt,profile="absent-cleared" if active else "unused",id=secrets.token_hex(16),input=digest(model),code=p.returncode,stdout=sha(p.stdout),
                              stderr=sha(p.stderr),server=trace,files=digest(initial),effects=digest(state))
    return traces
