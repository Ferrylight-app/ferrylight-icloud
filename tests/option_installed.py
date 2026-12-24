"""Observe the packaged launcher in disposable, non-overlapping working directories."""
import json
import re
import select
import http.client
import os
from pathlib import Path
import subprocess
import tempfile
from option_matrix import communicate, environment, Requests, bound, Parts, MAIL, MEDIA, FLAGS, args, files, digest, network, prepare, stamp
from local_notices import sink


def checkpoints(binary,work):
    """Observe both checkpoint names after a 503, then verify the byte range and publication."""
    import secrets
    before=network.mode,network.blob
    rows=[]
    try:
        network.blob=bytes(range(256))*65
        for extra in ([],["--temp-suffix",".partial"]):
            with tempfile.TemporaryDirectory(dir=work) as directory:
                dest=Path(directory)
                args=["-u","alice","--resume","-d",".",*extra]
                for mode in ("interrupt","ok"):
                    network.mode=mode
                    network.calls.clear()
                    p=subprocess.run([binary,"gateway","--allow-loopback","--session",str(Path(work)/"session"),*args],
                                     input=network.probes().encode(),cwd=directory,capture_output=True,timeout=12)
                    assert all(auth=="Bearer "+network.secret for _,auth,_ in network.calls)
                    file,=dest.iterdir()
                    assert not file.is_symlink() and file.is_file()
                    if mode=="interrupt":
                        assert re.fullmatch(r"ferrylight-[a-f0-9]+[.](part|partial)",file.name)
                    rows.append(dict(id=secrets.token_hex(16),argv=args,status=p.returncode,out=digest(p.stdout),err=digest(p.stderr),
                                     path=file.suffix if mode=="interrupt" else file.name,content=digest(file.read_bytes()),
                                     calls=[[path.partition("?")[0],span] for path,_,span in network.calls]))
        return rows
    finally:
        network.mode,network.blob=before


def collect(exe,ca,key,port,profile,start,trace,login,confidential,fresh):
    binary=exe.with_name("ferrylight-download")
    result={}
    with network.run() as work,sink(ca,key,matrix="installed") as (received,mail,_,secret,*_):
        network.blob=network.JPEG
        seeds=("cookie-directory","domain")
        order=[(k,i) for k in FLAGS if k not in seeds for i in range(2)]
        order.extend((k,i) for i in range(2) for k in seeds)
        for name,side in order:
            result.setdefault(name,[])
            with tempfile.TemporaryDirectory(dir=work) as directory:
                root=Path(directory)
                prepare(root,name)
                received.clear()
                network.calls.clear()
                network.mode="matrix-unicode" if name=="keep-unicode-in-filenames" else "matrix"
                network.server.counter=Requests() if name=="threads-num" else None
                gateway=name in MEDIA
                values=dict(PORT=mail[3],HOOK=str(root/"notice"),alice="alice" if gateway else profile)
                argv=[values.get(a,a) for a in args(name,side)]
                behavior="matrix-mail" if name in MAIL else "matrix-consent" if name=="adp-web-access" else ""
                data=b""
                if "--smtp-password" in argv:
                    data=secret.encode()+b"\n"
                if gateway:
                    base=["gateway","--allow-loopback","--session",str(Path(work)/"session")]
                    if name=="username" and not side:
                        for extra in (["-u"],["--delete-after-download"],["--foreign"],["--auto-delete"]):
                            bad=subprocess.run([binary,*base,*argv,*extra],cwd=root,input=b"",capture_output=True,timeout=5)
                            expected=(b"argument -u/--username: expected one argument\n",b"") if extra==["-u"] else (b"",b"Invalid arguments\n")
                            assert bad.returncode==2 and (bad.stdout,bad.stderr)==expected and not network.calls
                    data=network.probes().encode()
                else:
                    base=["direct","--local-ca",str(ca),"--port",str(port)]
                    if "--password-provider" in argv or "--password" in argv:
                        behavior="rechallenge"
                        data=login.encode()
                if name=="domain" and side:
                    start("trusted")
                    absent=subprocess.run([binary,*base,*argv],cwd=root,input=b"",capture_output=True,timeout=10)
                    assert absent.returncode==1 and not trace()
                    seed=subprocess.run([binary,*base,*argv,"--password","-"],cwd=root,input=login.encode(),
                                        capture_output=True,timeout=25)
                    confidential(absent.stdout+absent.stderr+seed.stdout+seed.stderr)
                    assert seed.returncode==0 and [r[1] for r in trace()]==["init/cn","complete/cn","accountLogin/cn"]
                if name=="cookie-directory" and side:
                    start("trusted")
                    seed=subprocess.run([binary,*base,*argv,"--password","-"],cwd=root,input=login.encode(),
                                        capture_output=True,timeout=25)
                    assert seed.returncode==0 and [r[1] for r in trace()]==["init","complete","accountLogin"]
                    confidential(seed.stdout+seed.stderr)
                    assert [f.name for f in (root/"private").iterdir()]==[".direct-namespace"]
                    assert len((root/"private/.direct-namespace").read_bytes())==32
                case=start(behavior)
                parts=Parts(root)
                with subprocess.Popen([binary,*base,*argv],cwd=root,env=environment(dict(os.environ,PATH="/nonexistent"),root,name),
                                      stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                    browser=[]
                    prefix=b""
                    if "--webui-api" in argv:
                        assert select.select([p.stdout],[],[],10)[0]
                        prefix=p.stdout.readline()
                        address=prefix.decode().strip()
                        assert re.fullmatch(r"http://127[.]0[.]0[.]1:[0-9]{1,5}",address)
                        def visit(path,code,body=None):
                            conn=http.client.HTTPConnection("127.0.0.1",int(address.rsplit(":",1)[1]),timeout=4)
                            try:
                                conn.request("GET" if body is None else "POST",path,body,
                                             headers={"Origin":address,"Content-Type":"application/x-www-form-urlencoded"})
                                response=conn.getresponse()
                                content=response.read()
                                confidential(content)
                                assert response.status==code and response.getheader("Cache-Control")=="no-store"
                                browser.append([path,response.status])
                                return content
                            finally:
                                conn.close()
                        assert json.loads(visit("/status",200))=={"status":"waiting"}
                        page=visit("/",200)
                        token=re.search(rb'name="approve" value="([A-Za-z0-9_-]+)"',page)[1]
                        visit("/",403,b"approve="+b"x"*len(token))
                        visit("/",200,b"approve="+token)
                    out,err,watch=communicate(p,data,name=="watch-with-interval" and side)
                if name=="watch-with-interval" and side:
                    assert p.returncode==130 and sorted(f.name for f in (root/"out").iterdir())==["asset.original","second.original"]
                confidential(out+err)
                if browser:
                    assert prefix.startswith(b"http://127.0.0.1:")
                for artifact in root.rglob("*"):
                    assert not artifact.is_symlink()
                    if artifact.is_file():
                        assert secret.encode() not in artifact.read_bytes()
                assert all(s.encode() not in out+err for s in (profile,network.secret,secret))
                calls=trace()
                if gateway:
                    assert not calls and all(a=="Bearer "+network.secret for _,a,_ in network.calls)
                    calls=[[path.partition("?")[0]+("/end" if name=="watch-with-interval" and path.endswith("&cursor=second") else ""),span]
                           for path,_,span in network.calls]
                else:
                    assert not network.calls
                row=dict(id=case,argv=args(name,side),source=stamp(name),watch=watch,status=p.returncode,out=digest(prefix+out),browser=browser,port=int(address.rsplit(":",1)[1]) if browser else None,body=digest(out),err=digest(err),
                         server=calls,parts=parts.close(),files=files(root),mail=received.copy(),peak=network.server.counter.peak if network.server.counter else 0,
                         profile=(root/"private/.direct-namespace").is_file())
                if os.getenv("DEBUG_OPTION"):
                    print(name,side,p.returncode,len(out),len(err),calls[:8],row["mail"],len(row["files"]),flush=True)
                result[name].append(row)
        report=bound(result,digest(binary.read_bytes()))
        from option_matrix import terminal_progress
        report["tty"]=terminal_progress(binary,work)
        report["checkpoints"]=checkpoints(binary,work)
    path=Path(os.environ["FL_INSTALLED_OPTIONS"])
    report["fresh"]=fresh(report,binary)
    report["reference"]=digest(path.with_name("option-reference.json").read_bytes())
    path.write_text(json.dumps(report))
