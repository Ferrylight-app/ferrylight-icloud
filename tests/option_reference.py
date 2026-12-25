"""One disposable provider per comparison pass. The child can connect only to these loopback ports."""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from option_matrix import communicate, watch_boundary, environment, Requests, bound, Parts, MAIL, FLAGS, args, files, digest, network, prepare, stamp
from local_notices import sink

class Peer(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def serve(self):
        path=self.path
        body=self.rfile.read(int(self.headers.get("Content-Length",0)))
        data=json.loads(body or b"{}") or {}
        op=path.split("/")[-1]
        policy=getattr(self.server,"policy",None)
        if self.server.flag=="study":
            from automation_study import OWNERS,picture
            import time
            s=self.server
            if op=="validate":
                s.index=OWNERS.index(self.headers["Cookie"].removeprefix("study="))
                s.serial+=1
                s.timing.append(time.monotonic_ns())
                s.policy={"asset":picture(s.index)}
                if not s.multi and (s.serial>=2 or s.expanded):
                    s.policy["second"]=picture(3)
                    if s.expanded==2:
                        s.policy["third"]=picture(4)
                policy=s.policy
                if s.index==1 and s.denied:
                    s.sequence.append("bob/403")
                    self.send_response(403)
                    self.send_header("Content-Type","application/json")
                    self.end_headers()
                    self.wfile.write(b'{"reason":"denied","errorCode":"403"}')
                    return
            if op=="validate" or op in policy:
                s.sequence.append(OWNERS[s.index]+"/"+op)
        def selection(kind):
            if "HiddenBy" in kind:
                return []
            deleted="DeletedByExpungedDate" in kind
            return [k for k in policy if k!="motion" and ("p"+k in self.server.removed)==deleted]
        if op in ("validate","accountLogin"):
            op+="/"+path.split("/")[1]
            challenge=self.server.flag in MAIL or self.server.flag.startswith("mfa-") and not self.server.trust
            reply=dict(dsInfo=dict(dsid="123",hsaVersion=2,hasICloudQualifyingDevice=True),hsaTrustedBrowser=not challenge,
                       hsaChallengeRequired=challenge,webservices=dict(ckdatabasews=dict(url="https://peer.invalid")))
        elif op=="list":
            reply=dict(zones=[dict(zoneID=dict(zoneName="SharedSync-one"))] if "/shared/" in path else [dict(zoneID=dict(zoneName="PrimarySync"))])
        elif op=="batch":
            count=2
            if policy:
                kind,=data["batch"][0]["query"]["filterBy"]["fieldValue"]["value"]
                op="count-"+kind
                count=len(selection(kind))
                if self.server.incomplete and "WithoutHiddenOrDeleted" in kind:
                    count+=1
                    op="incomplete-"+op
            reply=dict(batch=[dict(records=[dict(fields=dict(itemCount=dict(value=count)))])])
        elif op=="query":
            q=data["query"]
            kind=q["recordType"]
            op=kind
            rows=[]
            if kind=="CheckIndexingState":
                rows=[dict(fields=dict(state=dict(value="FINISHED")))]
            elif kind.startswith("CPLAssetAndMaster"):
                keys=selection(kind) if policy else [key for key in ("asset","second") if "p"+key not in self.server.removed]
                for key in keys[q["filterBy"][0]["fieldValue"]["value"]:]:
                    name=("café" if key=="asset" and self.server.flag=="keep-unicode-in-filenames" else key)+".JPG"
                    resource=dict(size=len(network.JPEG),downloadURL="https://peer.invalid/media",fileChecksum="AA==")
                    if policy:
                        resource.update(size=len(policy[key]),downloadURL="https://peer.invalid/"+key)
                    fields=dict(itemType=dict(value="public.jpeg"),filenameEnc=dict(value=name,type="STRING"),
                                resOriginalRes=dict(value=resource),resOriginalFileType=dict(value="public.jpeg"))
                    if policy and "motion" in policy and key=="asset":
                        fields.update(resOriginalVidComplRes=dict(value=dict(size=len(policy["motion"]),downloadURL="https://peer.invalid/motion",fileChecksum="AA==")),
                                      resOriginalVidComplFileType=dict(value="com.apple.quicktime-movie"))
                    dates=getattr(self.server,"dates",None)
                    date=dates[key] if dates else 1700000000
                    metadata=dict(masterRef=dict(value=dict(recordName=key)))
                    if date is not None: metadata["assetDate"]=dict(value=date*1000)
                    rows.extend([dict(recordName=key,recordType="CPLMaster",fields=fields),
                                 dict(recordName="p"+key,recordChangeTag="1",recordType="CPLAsset",
                                      fields=metadata)])
            if self.server.flag=="watch-with-interval" and kind.startswith("CPLAssetAndMaster"):
                op+="/"+str(len(rows))
            reply=dict(records=rows)
        elif op=="modify":
            rec=data["operations"][0]["record"]
            assert rec["fields"]["isDeleted"]["value"]==1 and rec["recordName"] in ("passet","psecond","pthird")
            assert rec["recordName"] not in self.server.removed
            if policy and self.server.conflict and rec["recordName"]==getattr(self.server,"conflict_id","psecond"):
                self.server.calls.append("conflict-"+rec["recordName"])
                self.send_response(409)
                self.send_header("Content-Type","application/json")
                raw=getattr(self.server,"conflict_body",json.dumps(dict(serverErrorCode="TRY_AGAIN_LATER",reason="retry")).encode())
                cut=getattr(self.server,"conflict_cut",False)
                self.send_header("Content-Length",str(len(raw)+int(cut)))
                if cut: self.close_connection=True
                self.end_headers()
                self.wfile.write(raw)
                return
            self.server.removed.add(rec["recordName"])
            op+="-"+rec["recordName"]
            reply=dict(records=[rec])
        elif policy and op in policy:
            reply=policy[op]
        elif op=="media":
            if self.server.flag=="threads-num":
                self.server.counter.hold()
            reply=network.JPEG
        elif op=="requestWebAccessState":
            reply=dict(isWebAccessAllowed=True,isDeviceConsentedForPCS=True)
        elif op=="requestPCS":
            reply=dict(status="success")
        elif op=="auth":
            reply=b'<script type="application/json" class="boot_args">{"direct":{"twoSV":{"phoneNumberVerification":{"trustedPhoneNumbers":[{"id":1,"obfuscatedNumber":"***"}]}}}}</script>'
        elif op=="trust":
            assert self.server.verified
            self.server.trust=True
            reply={}
        elif op=="securitycode":
            if self.command=="POST":
                assert data["securityCode"]["code"]=="123456"
                self.server.verified=True
            op=self.command+"-code"
            reply={}
        elif op=="generateSessionIdToken":
            reply={}
        else:
            op="other"
            reply={}
        if len(self.server.calls)>500:
            raise RuntimeError("unbounded traversal")
        self.server.calls.append(op)
        raw=reply if isinstance(reply,bytes) else json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Content-Type","application/octet-stream" if isinstance(reply,bytes) else "application/json")
        self.end_headers()
        self.wfile.write(raw)

    do_GET=do_POST=do_PUT=serve


def information():
    """Run the same six isolated invocations as the installed gateway."""
    trials=[]
    for flag,other in (("--help","--version"),("--version","--help")):
        group=[]
        trials.append(group)
        for args in ([],[flag],[other,flag]):
            with tempfile.TemporaryDirectory() as work:
                # The peer guard rejects DNS, listener creation and outbound
                # traffic. Count attempted network operations even if caught.
                env=dict(HOME=work,PATH=work,TZ="UTC",COLUMNS="80",LC_ALL="C.UTF-8",
                         PYTHONPATH=os.environ["PYTHONPATH"],FL_INFORMATION="1")
                entry=Path(__file__).with_name("option_peer.py").resolve()
                p=subprocess.run([sys.executable,"-B",entry,"0","0",*args],cwd=work,env=env,
                                 stdin=subprocess.DEVNULL,timeout=15,capture_output=True)
                root=Path(work)
                group.append([secrets.token_hex(16),args,p.returncode,digest(p.stdout),digest(p.stderr),
                              int((root/"attempt").exists()),len(list(root.iterdir()))])
    return trials


def auth_log(out,root):
    import re
    # Retain the SHA of the original stream separately. Check every message
    # with only the observed private directory and timestamp made portable.
    assert out.endswith(b"\n")
    lines=[]
    original=[]
    for line in out.decode().splitlines():
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} .+",line)
        lines.append(line[20:].replace(str(root),"<root>"))
        original.append(line[:20]+lines[-1].replace("<root>",str(root)))
    assert ("\n".join(original)+"\n").encode()==out
    return digest(("\n".join(lines)+"\n").encode())


def collect(output,selected):
    result={}
    observations=[]
    with tempfile.TemporaryDirectory() as work,ThreadingHTTPServer(("127.0.0.1",0),Peer) as peer:
        threading.Thread(target=peer.serve_forever,daemon=True).start()
        ca,key=[Path(work)/name for name in ("cert","key")]
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
                        "-addext","subjectAltName=IP:127.0.0.1,IP:127.0.0.2","-keyout",key,"-out",ca],check=True,stderr=subprocess.DEVNULL)
        with sink(ca,key,matrix="pinned",literal=True) as (received,mail,_,secret,*_):
            port=mail[3]
            for name in selected:
                result[name]=[]
                for side in range(2):
                    with tempfile.TemporaryDirectory(dir=work) as directory:
                        root=Path(directory)
                        prepare(root,name)
                        for vault in (root/".pyicloud",root/"private"):
                            vault.mkdir(mode=0o700,exist_ok=True)
                            (vault/"alice.session").write_text(json.dumps(dict(session_token="offline",session_id="fake",scnt="state")))
                        argv=[dict(PORT=port,HOOK=str(root/"notice")).get(a,a) for a in args(name,side)]
                        env=dict(PATH="/usr/bin:/bin",HOME=directory,LC_ALL="C.UTF-8",TZ="UTC",PYTHONPATH=os.environ["PYTHONPATH"],
                                 SSL_CERT_FILE=str(ca),PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")
                        peer.counter=Requests()
                        peer.flag=name
                        peer.calls=[]
                        peer.removed=set()
                        peer.trust=peer.verified=False
                        received.clear()
                        cmd=[sys.executable,"-B",Path(__file__).with_name("option_peer.py").resolve(),str(peer.server_port),port,*argv]
                        parts=Parts(root)
                        ident=secrets.token_hex(16)
                        with subprocess.Popen(cmd,cwd=root,env=environment(env,root,name),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                            assert list(p.args[5:])==argv
                            stdin=b"123456\n" if name.startswith("mfa-") else b""
                            if name=="adp-web-access":
                                from adp_observer import observe
                                out,err=p.communicate(stdin,timeout=35)
                                observations.append(observe(out,root,ident,side,peer.calls))
                                watch=None
                            else:
                                out,err,watch=communicate(p,stdin,name=="watch-with-interval" and side,reference=True)
                                if watch:
                                    assert watch_boundary(out,True)==peer.calls.count("CheckIndexingState")
                        assert secret.encode() not in out+err
                        if os.getenv("DEBUG_OPTION"):
                            print(name,side,p.returncode,peer.calls[:10],received,len(files(root)),flush=True)
                        parsed=auth_log(out,root) if name in ("adp-web-access","webui-api","webui-host") else None
                        import stream_capture
                        stream_capture.record("option",[ident,name,side,stamp(name)],p.returncode,out,err)
                        result[name].append(dict(raw=digest(out),id=ident,argv=args(name,side),source=stamp(name),watch=watch,status=p.returncode,parts=parts.close(),out=parsed or digest(out),
                                                 err=digest(err),files=files(root),server=peer.calls,mail=received.copy(),peak=peer.counter.peak,
                                                 profile=[(root/d/"alice").exists() for d in (".pyicloud","private")]))
                        if parsed:
                            row=result[name][-1]
                            row["stream"]=digest(json.dumps([row["id"],row["source"],row["raw"],parsed]).encode())
                        stream_capture.observation("option",name,side,result[name][-1])
        from option_matrix import terminal_progress
        tty=terminal_progress(None,work,peer)
        peer.shutdown()
        report=bound(result,os.environ["OPTION_SOURCE"])
        if set(selected)==set(FLAGS):
            from option_fresh import collect as fresh
            report["fresh"]=fresh(report,ca,key)
    if set(selected)==set(FLAGS):
        import gateway_pairs
        report["gateway"]=gateway_pairs.collect()
        report["info"]=information()
        report["tty"]=tty
    if observations:
        witness=bound({"adp-web-access":observations},os.environ["OPTION_SOURCE"])
        Path(output).with_name("adp-witness.json").write_text(json.dumps(witness))
    Path(output).write_text(json.dumps(report))


if __name__=="__main__":
    import signal
    signal.signal(signal.SIGINT,signal.default_int_handler)
    collect(sys.argv[1],sys.argv[2:] or FLAGS)
