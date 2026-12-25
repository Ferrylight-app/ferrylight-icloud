"""One private PTY, a disposable vault, and a loopback-only CloudKit peer."""
import json
import os
from pathlib import Path
import pty
import re
import select
import subprocess
import termios
import time

from policy_direct import Approvals, Library
from policy_pairs import MEDIA, MOVIE


def identity(path):
    stat=path.stat()
    return stat.st_dev,stat.st_ino


def birth(path):
    # GNU stat retains nanoseconds. %W alone would truncate to seconds.
    result=subprocess.check_output(["/usr/bin/stat","-c","%w","--",path],env={"TZ":"UTC","LC_ALL":"C"},timeout=5).strip()
    assert result and result!=b"-"
    return result


def reallocate(folder,root,attr,marker):
    old=identity(folder)
    born=birth(folder)
    assert os.getxattr(folder,attr)==marker
    assert {f.name for f in folder.iterdir()}=={k+".JPG" for k in MEDIA}
    for key,data in MEDIA.items():
        path=folder/(key+".JPG")
        assert not path.is_symlink() and path.is_file() and path.stat().st_nlink==1 and path.read_bytes()==data
    for key in MEDIA:
        (folder/(key+".JPG")).unlink()
    folder.rmdir()
    time.sleep(.5)
    for n in range(512):
        candidate=root/("recycle-"+str(n))
        candidate.mkdir(mode=0o700)
        if identity(candidate)!=old:continue
        assert birth(candidate)!=born and attr not in os.listxattr(candidate)
        print("inode matched",n+1,old,identity(candidate),"birth",born,birth(candidate),flush=True)
        return candidate
    print("inode miss: no match in 512 allocations",flush=True)
    raise AssertionError("no physical inode reuse evidence")


def check(exe, ca, server, profile, root, start, trace, confidential, owner, *, recycle=False, migrate=None):
    server.approvals=Approvals()
    binary=exe.with_name("ferrylight-download")
    cases=("success","cancel","version","changed","partial","alias","lost","lost-active","foreign","denied","live")
    if recycle:
        root=root/"allocator"
        root.mkdir(mode=0o700)
    for test in (("lost-active",) if recycle or migrate else cases):
        lib=server.pair=Library("partial",owner)
        lib.live=test=="live"
        folder=root/("review-"+test)
        folder.mkdir(mode=0o700)
        work=str(folder)
        cmd=[binary,"direct","--local-ca",str(ca),"--port",str(server.server_port),"-u",profile,
             "-d",work,"--folder-structure","none","--delete-after-download","--confirm-write","-"]
        if test=="foreign": (folder/"asset.JPG").write_bytes(b"other")
        start("never")
        bad=subprocess.run(cmd,cwd=folder,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
        assert bad.returncode==2 and not trace() and not lib.writes
        def invoke(mode,prompt):
            assert Path(cmd[cmd.index("-d")+1])==folder and work==str(folder)
            count=len(lib.attempts)
            start(mode)
            terminal,slave=pty.openpty()
            try:
                with subprocess.Popen(cmd,cwd=folder,env=dict(os.environ,PATH="/nonexistent"),
                                      stdin=slave,stderr=slave,stdout=subprocess.PIPE) as p:
                    try:
                        proof=None
                        if prompt:
                            message=b""
                            deadline=time.monotonic()+60
                            while not message.endswith(b": "):
                                assert time.monotonic()<deadline and p.poll() is None
                                if select.select([terminal],[],[],.2)[0]:
                                    message+=os.read(terminal,512)
                                    assert len(message)<512
                            confidential(message)
                            match=re.fullmatch(rb"Review ([12]) new originals in the private directory\. To move their cloud assets to Recently Deleted type ([a-f0-9]{64}): ",message)
                            assert match and int(match[1])==(1 if test=="foreign" else 2)
                            proof=match[2]
                            assert not termios.tcgetattr(slave)[3]&termios.ECHO
                            assert proof not in Path(f"/proc/{p.pid}/cmdline").read_bytes()
                            assert not lib.writes
                            for k,data in MEDIA.items():
                                assert (folder/(k+".JPG")).read_bytes()==(b"other" if test=="foreign" and k=="asset" else data)
                            if lib.live:assert (folder/"asset.JPG.mov").read_bytes()==MOVIE
                            if test=="changed":(folder/"second.JPG").write_bytes(b"changed")
                            if test=="version":lib.tags["second"]="new-tag"
                            os.write(terminal,(b"decline" if test=="cancel" else proof)+b"\n")
                        output=p.communicate(timeout=90)[0]
                        diagnostics=b""
                        while select.select([terminal],[],[],0)[0]:
                            diagnostics+=os.read(terminal,512)
                        confidential(output+diagnostics)
                        assert not diagnostics.strip() and (not proof or proof not in output+diagnostics)
                        row=json.loads(output)
                        assert not {"confirmation","targets"} & set(row)
                        for token in [profile,work,*lib.tags.values(),*(v for pair in lib.ids.values() for v in pair)]:
                            assert token.encode() not in output+diagnostics
                        writes=[x[2] for x in trace() if x[1]=="modify"]
                        assert len(lib.attempts)==count+len(writes)
                        print("review",test,p.returncode,row["stage"],row.get("completed"),row.get("unconfirmed"),writes,flush=True)
                        return p.returncode,row,writes
                    finally:
                        if p.poll() is None:p.kill()
            finally:
                os.close(terminal)
                os.close(slave)
        mode={"partial":"cut","alias":"alias","lost":"lost","lost-active":"lost-active","denied":"denied"}.get(test,"ok")
        status,result,writes=invoke("policy-pair-"+mode,test not in ("partial","alias"))
        if test in ("partial","alias","changed","version","cancel"):
            assert status==1 and not lib.writes and not writes
            if test in ("partial","alias"):assert not list(folder.iterdir())
            continue
        if test in ("lost","lost-active","denied"):
            assert status==1 and result["unconfirmed"]==1 and result["completed"]==0 and len(writes)==1
            assert lib.writes==(["asset"] if test=="lost" else [])
            if migrate:
                assert lib.attempts==["asset"] and writes==[200] and not lib.writes
                migrate(ca,server,profile,lib,folder)
                folder=root/"second-generation"
                folder.mkdir(mode=0o700)
                work=str(folder)
                cmd[cmd.index("-d")+1]=work
                status,result,writes=invoke("policy-pair",False)
                assert status==1 and result["stage"]=="pending-review" and not writes
                assert not lib.writes and lib.attempts==["asset"]
                lib=server.pair=Library("partial",owner)
                status,result,writes=invoke("policy-pair",True)
                assert status==0 and lib.writes==lib.attempts==["asset","second"] and writes==[200,200]
                continue
            attr="user.ferrylight.review"
            marker=os.getxattr(folder,attr)
            assert len(marker)==32
            if test=="lost":
                # A rename preserves the pending operation. Loss or replacement
                # of the marker must not silently establish a new identity.
                previous=identity(folder)
                folder=folder.rename(root/"renamed")
                assert previous==identity(folder) and os.getxattr(folder,attr)==marker
                work=str(folder)
                cmd[cmd.index("-d")+1]=work
                os.removexattr(folder,attr)
                for replacement in (None,os.urandom(32)):
                    if replacement:os.setxattr(folder,attr,replacement)
                    status,result,writes=invoke("policy-pair",False)
                    assert status==1 and result["stage"]=="directory" and not writes
                os.setxattr(folder,attr,marker)
            status,result,writes=invoke("policy-pair",False)
            assert not writes
            if test=="lost":
                assert status==0 and result["stage"]=="reconciled" and result["unconfirmed"]==0
            else:
                assert status==1 and result["unconfirmed"]==1
                if test=="lost-active":
                    assert lib.attempts==["asset"] and not lib.writes
                    if recycle:
                        folder=reallocate(folder,root,attr,marker)
                        work=str(folder)
                        cmd[cmd.index("-d")+1]=work
                    else:
                        previous=identity(folder)
                        held=folder.rename(root/"held")
                        folder.mkdir(mode=0o700)
                        assert identity(folder)!=previous and identity(held)==previous
                        os.setxattr(folder,attr,marker)
                        status,result,writes=invoke("policy-pair",False)
                        assert status==1 and result["stage"]=="directory" and not writes
                        assert os.getxattr(folder,attr)==marker
                        # Only remove the synthetic copy just installed above.
                        os.removexattr(folder,attr)
                    asset,master=lib.ids["asset"]
                    for subject,tag in [((asset,master),lib.tags["asset"]),((asset,master),"changed-version"),
                                        ((asset,"another-master"),"fresh"),(("another-asset",master),"fresh")]:
                        lib.ids["asset"]=subject
                        lib.tags["asset"]=tag
                        status,result,writes=invoke("policy-pair",False)
                        assert status==1 and result["stage"]=="pending-review" and not writes
                        assert lib.attempts==["asset"] and not lib.writes and not list(folder.iterdir())
                    new_marker=os.getxattr(folder,attr)
                    assert len(new_marker)==32 and new_marker!=marker
                    if not recycle:
                        assert os.getxattr(held,attr)==marker
                        assert all((held/(k+".JPG")).read_bytes()==v for k,v in MEDIA.items())
                    for k in MEDIA:(folder/(k+".JPG")).write_bytes(b"foreign")
                    status,result,writes=invoke("policy-pair",False)
                    assert status==0 and result["stage"]=="skipped" and not writes
                    lib=server.pair=Library("partial",owner)
                    status,result,writes=invoke("policy-pair",False)
                    assert status==0 and result["stage"]=="skipped" and not writes
                    for k in MEDIA:
                        f=folder/(k+".JPG")
                        assert f.read_bytes()==b"foreign"
                        f.rename(root/("preserved-"+k))
                    status,result,writes=invoke("policy-pair",True)
                    assert status==0 and writes==[200,200] and lib.attempts==lib.writes==["asset","second"]
                    assert all((folder/(k+".JPG")).read_bytes()==v and (root/("preserved-"+k)).read_bytes()==b"foreign" for k,v in MEDIA.items())
                    status,result,writes=invoke("policy-pair",False)
                    assert status==0 and not writes and lib.attempts==["asset","second"]
                    assert os.getxattr(folder,attr)==new_marker
                    print("review isolated", "physical" if recycle else "distinct",flush=True)
                continue
        else:
            expected=["second"] if test=="foreign" else ["asset","second"]
            assert status==0 and result["stage"]=="retained" and result["completed"]==len(expected)
            assert lib.writes==expected and writes==[200]*len(expected)
        status,result,writes=invoke("policy-pair",False)
        assert status==0 and not writes and result["stage"]=="skipped" and result["completed"]==0
        if test=="foreign":assert (folder/"asset.JPG").read_bytes()==b"other"
        if lib.live:assert (folder/"asset.JPG.mov").read_bytes()==MOVIE
