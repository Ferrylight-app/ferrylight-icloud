"""Use the pinned CLI engine, replacing the account boundary with an isolated library."""
import itertools
import os
import json
from observations import compare,digest
from pathlib import Path
import subprocess
import sys
import network as net
from observations import invocation
from pinned_engine import oracle,JPEG_INPUT


def execute(cmd,fixture=JPEG_INPUT):
    # pinned_engine.oracle explicitly requests error-only logging.
    # Record that exact verbosity on both sides. Default-level comparisons
    # run separately in gateway_pairs with no added or removed flags.
    cmd=[*gateway,"--log-level","error",*cmd[len(gateway):]]
    run=invocation(cmd,fixture)
    p=subprocess.run(cmd,input=net.probes(),text=True,capture_output=True,timeout=10)
    assert p.args==cmd
    return p,run


gateway=[sys.executable,"-I","clients/downloader.py",str(Path(sys.argv[1]).resolve().parent),"gateway"]
with net.run() as host:
    root=Path(host)
    original={x.name:x.read_bytes() for x in root.iterdir()}
    net.mode="jpeg-library"
    cases=[["--auth-only"],["--list-libraries"],["-l"],["--library","PrimarySync","--list-albums"]]
    for mode in [["--only-print-filenames"],["--dry-run"]]:
        for opts in ([],["--size","original"],["--recent","0"],["--recent","1"],["--until-found","1"],
                     ["--skip-photos"],["--skip-videos"],["-a","Trip"],["--force-size"],["--threads-num","3"],
                     ["--watch-with-interval","0"],["--no-progress-bar"],["--ignore-indexing-state"],
                     ["--live-photo-size","medium"],["--align-raw","original"],["--until-found","0"]):
            cases.append(["--directory",host,"--folder-structure","none","--skip-live-photos",*mode,*opts])
    assert len(cases)==36
    grid=[]
    for mode,recent,until,size,skip,album in itertools.product(
            ["--only-print-filenames","--dry-run"],[[],["--recent","0"],["--recent","1"]],
            [[],["--until-found","0"],["--until-found","1"]],[[],["--size","original"]],
            [[],["--skip-photos"],["--skip-videos"]],[[],["-a","Trip"]]):
        grid.append(["--directory",host,"--folder-structure","none","--skip-live-photos",mode,*recent,*until,*size,*skip,*album])
    assert len(grid)==216
    covered=set()
    for i,flags in enumerate(cases+grid):
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*flags]
        p,trial=execute(cmd)
        status,out,err,seen,baseline=oracle(flags)
        assert (status,out,err)==(p.returncode,p.stdout,p.stderr)==(0,out,""),(flags,status,out,err,seen)
        key="engine."+str(i) if i<len(cases) else "grid."+str(i-len(cases))
        def result(code,stdout,stderr,media):
            return code,stdout.replace(host,"$DIR"),stderr,dict(media=media,writes=[])
        a=result(status,out,err,seen.count("media"))
        b=result(p.returncode,p.stdout,p.stderr,sum(path.startswith("/media?") for path,*_ in net.calls))
        compare("options",key,a,b,baseline,trial)
        for option in ["-u",*flags]:
            if option.startswith("-") and option not in covered:
                # A separate pair per option, even when the same combination
                # is also part of a grid. No reuse of an engine observation.
                net.calls.clear()
                q,trial2=execute(cmd)
                code,stdout,stderr,opened,ref2=oracle(flags)
                left=result(code,stdout,stderr,opened.count("media"))
                right=result(q.returncode,q.stdout,q.stderr,sum(path.startswith("/media?") for path,*_ in net.calls))
                assert left==a and right==b
                compare("options",option+".success",left,right,ref2,trial2)
                covered.add(option)
        indexed="--list-albums" in flags or "-l" in flags or "--directory" in flags
        # A downloader preview checks availability without writing a file.
        skipped="--skip-photos" in flags or any(
            key in ("--recent","--until-found") and value=="0" for key,value in zip(flags,flags[1:]))
        if "--dry-run" in flags and not skipped:
            assert seen.pop()=="media"
        assert seen==(["alice","index"] if indexed else ["alice"])
        probes=[r for path,_,r in net.calls if path.startswith("/media?")]
        assert probes==(["bytes=0-0"] if "--dry-run" in flags and not skipped else [])
        assert a==b and len(net.calls)==(3 if indexed else 1)+len(probes)
        assert {x.name:x.read_bytes() for x in root.iterdir()}==original
    # Exercise unlisted values as well as the fixed comparison inventory.
    for flags,present in [
            (["--exclude-filename","unrelated*","--exclude-filename","a?s*.JpG"],False),
            (["--skip-created-after","1970-01-01T00:00:00.499Z"],False),
            (["--skip-created-before","1970-01-01T00:00:00.500Z"],True),
            (["--skip-created-after","1970-01-01T00:00:00.500Z"],True),
            (["--skip-created-before","1970-01-01T00:00:00.501Z"],False)]:
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",
             "--dry-run","-d",host,*flags]
        p,_=execute(cmd)
        assert not p.returncode and not p.stdout and not p.stderr
        assert sum(path.startswith("/media?") for path,*_ in net.calls)==int(present)
        assert {x.name:x.read_bytes() for x in root.iterdir()}==original
    for flags in (["--exclude-filename","[a]"],["--exclude-filename","x"]*33,
                  ["--skip-created-after","2026-02-29"],["--file-match-policy","other"]):
        net.calls.clear()
        p,_=execute([*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",
                     "--dry-run","-d",host,*flags])
        assert p.returncode==2 and not net.calls
    for mode in ("probe-short","probe-ignored","probe-wrong","unsafe","external","two","live"):
        net.mode=mode
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",
             "--dry-run","-d",host,"--folder-structure","{:%Y/%m/%d}"]
        p,trial=execute(cmd)
        assert not p.stdout and net.secret not in p.stderr and net.second not in p.stderr
        assert p.returncode==int(mode not in ("two","live")),(mode,p.returncode)
        assert sum(path.startswith("/media?") for path,*_ in net.calls)==(2 if p.returncode==0 else 1)
        assert {x.name:x.read_bytes() for x in root.iterdir()}==original
    net.mode="jpeg-library"
    for folder in ("rust","reference"):
        (root/folder).mkdir(mode=0o700)
    # The pinned media server returns a full HTTP 200 on bytes=0-.
    # Check that transport as well as forced partial Content-Range replies.
    net.segment_limit=None
    for n in range(2):
        def download(folder):
            return ["-d",str(root/folder),"--folder-structure","none","--skip-live-photos","--temp-suffix",".tmp"]
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*download("rust")]
        p,trial=execute(cmd)
        status,out,err,seen,baseline=oracle(download("reference"))
        assert (status,out,err)==(p.returncode,p.stdout,p.stderr)==(0,"","")
        assert seen==["alice","index"]+([] if n else ["media"])
        assert [r for path,_,r in net.calls if path.startswith("/media?")]==([] if n else ["bytes=0-"])
        def inventory(folder):
            return sorted((p.name,digest(p.read_bytes())) for p in (root/folder).iterdir())
        compare("options","engine."+str(n+36),
                (status,out,err,dict(files=inventory("reference"),media=seen.count("media"))),
                (p.returncode,p.stdout,p.stderr,dict(files=inventory("rust"),media=sum(bool(r) for _,_,r in net.calls))),baseline,trial)
        for folder in ("rust","reference"):
            entries={p.name for p in (root/folder).iterdir()}
            assert entries=={"asset.JPG"},entries
            if folder=="rust":
                origin=json.loads((root/"session").read_bytes())["origin"]
                expected=digest(json.dumps([origin,"alice","PrimarySync"],separators=(",",":")).encode())
                assert os.getxattr(root/folder,"user.ferrylight.scope").hex()==expected
            assert (root/folder/"asset.JPG").read_bytes()==net.blob

    net.segment_limit=9000
    partial=root/"segmented"
    partial.mkdir(mode=0o700)
    for n in range(2):
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*download("segmented")]
        p,_=execute(cmd)
        assert (p.returncode,p.stdout,p.stderr)==(0,"","")
        assert [r for path,_,r in net.calls if path.startswith("/media?")]==([] if n else ["bytes=0-","bytes=9000-"])
        assert inventory("segmented")==inventory("reference")
        assert os.getxattr(partial,"user.ferrylight.scope").hex()==expected
    assert len(cases)==36
    print("PASS pinned CLI engine streams, status, indexing, media, disk and restart")

    for name,flags in {
            "watch-list":["-l","--watch-with-interval","1"],
            "watch-auth":["--auth-only","--watch-with-interval","1"],
            "watch-print":["-d",host,"--only-print-filenames","--watch-with-interval","1"],
            "video":["-d",host,"--video-directory",host,"--skip-videos"],
            "screenshot":["-d",host,"--screenshot-directory",host,"--skip-screenshots"],
            "live":["-d",host,"--live-photo-directory",host,"--skip-live-photos"],
            "xmp":["-d",host,"--xmp-sidecar-only","--until-found","1"],
            "skip":["-d",host,"--skip-videos","--skip-photos"]}.items():
        net.calls.clear()
        before={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*flags]
        p,trial=execute(cmd)
        status,out,err,seen,baseline=oracle(flags)
        assert not net.calls and not seen
        assert before=={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
        compare("options","conflict."+name,(status,out,err,seen),(p.returncode,p.stdout,p.stderr,net.calls),baseline,trial)
        assert (status,out,err)==(p.returncode,p.stdout,p.stderr) and status==2,name
    print("PASS 216 engine combinations and eight exact conflict diagnostics without IO")

    # Drive both implementations, including safety disagreements. No output
    # or paths are stored in the report. The temporary root must remain intact.
    extra={
        "--exclude-filename":["--exclude-filename","*.jpg"],
        "--file-match-policy":["--file-match-policy","name-id7"],
        "--skip-created-after":["--skip-created-after","2030-01-01"],
        "--skip-created-before":["--skip-created-before","2020-01-01"],
        "--xmp-sidecar-only":["--xmp-sidecar-only"],
        "--album":["--album","Trip"],"--skip-screenshots":["--skip-screenshots"],
        "--live-photo-mov-filename-policy":["--live-photo-mov-filename-policy","suffix"],
        "--xmp-sidecar":["--xmp-sidecar"],"--set-exif-datetime":["--set-exif-datetime"],
        "--temp-suffix":["--temp-suffix",".tmp"],
        "--video-directory":["--video-directory",host],
        "--screenshot-directory":["--screenshot-directory",host],
        "--live-photo-directory":["--live-photo-directory",host],
        "--username":[], "-d":[],
    }
    for key,options in extra.items():
        action="--dry-run" if key=="--xmp-sidecar-only" else "--only-print-filenames"
        flags=["-d",host,"--folder-structure","none",action,*options]
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"--username","alice",*flags]
        p,trial=execute(cmd)
        status,out,err,seen,baseline=oracle(flags,user="--username")
        assert before=={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
        assert not any(path.startswith("/media?") for path,*_ in net.calls)
        compare("options",key+".success",result(status,out,err,seen.count("media")),
                result(p.returncode,p.stdout,p.stderr,0),baseline,trial)
    import build_identity
    build_identity.verify()
    for flag in ("--version","-h","--help"):
        net.calls.clear()
        trial=invocation([*gateway,flag],JPEG_INPUT)
        p=subprocess.run([*gateway,flag],stdin=subprocess.DEVNULL,text=True,capture_output=True,timeout=10)
        status,out,err,seen,baseline=oracle([flag])
        assert not seen and not net.calls
        assert p.returncode==0 and not p.stderr
        if flag=="--version":
            import tomllib
            package=tomllib.loads(Path("Cargo.toml").read_text())["package"]
            def identity(candidate,reference):
                return (candidate==f'ferrylight-icloud {package["version"]} (compatibility target icloudpd 1.36.2)\n'
                        and reference=="version:0.0.1, commit sha:abcdefgh, commit timestamp:Fri Feb 13 23:31:30 2009 UTC\n")
            assert status==0 and not err and identity(p.stdout,out)
            for forged in (out,p.stdout.replace(package["version"],"0.0.0"),p.stdout.replace("1.36.2","1.36.1"),
                           p.stdout.replace("ferrylight-icloud","icloudpd"),p.stdout.strip()):
                assert not identity(forged,out)
            assert not identity(p.stdout,out.replace("abcdefgh","different"))
        else:
            assert p.stdout==out and all(option in p.stdout for row in Path("docs/options.md").read_text().splitlines()[7:]
                                         for option in row.split(" | ")[1].split())
        compare("options",flag+".success",(status,out,err,seen),(p.returncode,p.stdout,p.stderr,net.calls),baseline,trial)

    # These probes are intentionally allowed to disagree. The gate must
    # retain both observations, including an upstream decision to read.
    for name,flags in {
            "delete-list":["--delete-list",host+"/absent","--watch-with-interval","1"],
            "adoption":["-d",host,"--prune-orphans-adopt-existing","--only-print-filenames"],
            "profile":["--auth-only","--mfa-provider","webui","--mfa-no-auto-push"],
            "repeat":["--auth-only","--auth-only"],
            "duplicate-owner":["--auth-only","-u","alice","--auth-only"],
            "nested":["-d",host,"--only-print-filenames","-u","bob","-d",host+"/rust"]}.items():
        net.calls.clear()
        cmd=[*gateway,"--allow-loopback","--session",str(root/"session"),"-u","alice",*flags]
        if name=="nested":
            # The original shared-session command must still fail before I/O.
            p,_=execute(cmd)
            assert p.returncode==2 and not net.calls
            import tempfile
            with tempfile.TemporaryDirectory() as isolated:
                base=Path(isolated)
                nested=base/"rust"
                nested.mkdir(mode=0o700)
                bob=base/"profile"
                bob.write_text(json.dumps(dict(json.loads((root/"session").read_bytes()),owner="bob")))
                bob.chmod(0o600)
                def command(parent,child):
                    return [*gateway,"--allow-loopback","-u","alice","--session",str(root/"session"),
                            "-d",str(parent),"--only-print-filenames","-u","bob","--session",str(bob),"-d",str(child)]
                for invalid in [command(base,base),[f for f in command(base,nested) if f!="--only-print-filenames"]]:
                    q,_=execute(invalid)
                    assert q.returncode==2 and not net.calls
                flags=["-d",isolated,"--only-print-filenames","-u","bob","-d",str(nested)]
                status,out,err,seen,baseline=oracle(flags)
                p,trial=execute(command(base,nested))
                assert (status,out,err)==(p.returncode,p.stdout,p.stderr)==(0,out,"")
                assert out.splitlines()==[str(d/"1970/01/01/asset.JPG") for d in (base,nested)]
                assert not list(nested.iterdir()) and set(base.iterdir())=={bob,nested}
                assert len(net.calls)==6
                effects=[]
                for index,(path,token,_) in enumerate(net.calls):
                    assert token=="Bearer "+(net.secret if index<3 else net.second)
                    if path=="/libraries":
                        effects.append("alice" if index==0 else "bob")
                    elif "cursor=second" not in path:
                        assert path.startswith("/pages?")
                        effects.append("index")
                assert effects==seen
                compare("options","conflict.nested",(status,out.replace(isolated,"$DIR"),err,seen),
                        (p.returncode,p.stdout.replace(isolated,"$DIR"),p.stderr,effects),baseline,trial)
            continue
        p,trial=execute(cmd)
        status,out,err,seen,baseline=oracle(flags)
        assert before=={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
        effects=[]
        if name=="duplicate-owner":
            assert (p.returncode,p.stdout,p.stderr)==(status,out,err)==(0,"","")
            assert len(net.calls)==2
            for path,auth,_ in net.calls:
                assert auth=="Bearer "+net.secret and path=="/libraries"
                effects.append("alice")
        elif name=="repeat":
            assert (p.returncode,p.stdout,p.stderr)==(status,out,err)==(0,"","")
            assert len(net.calls)==1 and net.calls[0][1]=="Bearer "+net.secret
            effects.append("alice")
        else:
            assert p.returncode==2 and not net.calls
            if name in ("delete-list","adoption","profile"):
                assert (p.returncode,p.stdout,p.stderr)==(status,out,err)
        compare("options","conflict."+name,(status,out.replace(host,"$DIR"),err,seen),
                (p.returncode,p.stdout,p.stderr,effects),baseline,trial)
