"""Fresh installed CLI observers. No private client is needed for this half."""
import json
import os
import pty
import secrets
import select
import subprocess
import tempfile
import termios
from pathlib import Path
from mobile_dataset import CASES, FILE, EPOCH, dataset, digest, picture, sha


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
            source=folder/FILE
            source.write_bytes(picture())
            (folder/"capture-epoch").write_text(str(EPOCH))
            for path in folder.iterdir():
                os.utime(path,(EPOCH,EPOCH))
            def files():
                return {p.relative_to(root).as_posix():sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}
            initial=files()
            prefix=[exe,"--mobile","--local-ca",ca,"--port",str(port)]
            suffix=["--profile",profile]
            def invoke(words, data=b"", cwd=root):
                return subprocess.run(prefix+words+suffix,env=env,cwd=cwd,input=data,capture_output=True,timeout=30)
            active=name not in ("help","pipeline")
            if active and name!="terminal":
                start(None,None)
                before=invoke(["session","login"],(user+"\n"+password+"\n").encode())
                assert before.returncode==0 and not before.stderr and json.loads(before.stdout)["authenticated"]
                confidential(before.stdout)
            start(model,state)
            if not active:
                p=subprocess.run([exe,"--mobile",*args],env=env,input=b"WRITE\n" if name=="pipeline" else b"",
                                 cwd=root,capture_output=True,timeout=10)
            elif name=="terminal":
                master,slave=pty.openpty()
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
                                assert block.lstrip(b"\n")==prompt and not termios.tcgetattr(slave)[3]&termios.ECHO
                                err+=block
                                os.write(master,value.encode()+b"\n")
                            out,rest=child.communicate(timeout=20)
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
            elif name=="write-metadata":
                marker=folder/"capture-epoch"
                marker.write_text(str(EPOCH+1))
                bad=invoke(args,b"WRITE\n")
                assert bad.returncode==1 and not bad.stderr and not state and json.loads(bad.stdout)["stage"]=="audit"
                assert len(observe())==1 and observe()[0][2].endswith("/validate")
                marker.write_text(str(EPOCH))
                os.utime(marker,(EPOCH,EPOCH))
                start(model,state)
                p=invoke(args,b"WRITE\n")
                job=json.loads(p.stdout)["auditJob"]
                assert p.returncode==0 and json.loads(p.stdout)["captureTimeMs"]==1000*EPOCH
                clean=invoke(["live-check","--observe-cleanup",job])
                assert clean.returncode==0 and not clean.stderr and json.loads(clean.stdout)["stage"]=="cleanup-observed"
                assert state==dict(transfers=[sha(picture())]*2,commits=2,removed=True)
            else:
                p=invoke(["contract-check","--session",profile] if name in ("shape","transport") else args)
            confidential(p.stdout+p.stderr)
            assert all(x.encode() not in p.stdout+p.stderr for x in (user,password,profile))
            assert files()==initial
            assert p.returncode=={"shape":3,"transport":5,"pipeline":2}.get(name,0),(name,p.returncode)
            if active:
                result=json.loads(p.stdout)
                if name=="storage":
                    assert result["verifiedEndpoints"]==2 and result["used"]==42 and result["familyBytes"]==[42]
                elif name=="albums":
                    assert result["albums"]=={"album":["first","missing"]}
                    assert result["visibility"]=={"album":dict(indexed=1,outsideIndex=1)}
                    assert result["fieldTypes"]["CPLContainerRelation.itemId.string"]==2
                elif name=="people":
                    assert result["people"]=={"person":["crop"]}
                    assert result["fieldTypes"]["CPLFaceCrop.personRef.object"]==1
                elif name=="summary":
                    assert result["snapshot"]==3 and result["indexSummary"]["duplicateIds"]==2 and result["thumbnail"]["sha256"]==sha(picture())
                elif name in ("shape","transport"):
                    assert result["exitCode"]==p.returncode
                if name!="terminal":
                    assert not p.stderr
            trace=observe()
            assert bool(trace)==active
            traces[name]=dict(id=secrets.token_hex(16),input=digest(model),code=p.returncode,stdout=sha(p.stdout),
                              stderr=sha(p.stderr),server=trace,files=digest(initial),effects=digest(state))
            if active:
                start(None,None)
                assert not invoke(["session","logout"]).returncode
    return traces
