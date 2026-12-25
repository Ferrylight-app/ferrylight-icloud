"""One-factor experiments on the installed gateway downloader, independent of the argv error inventory."""
import hashlib
import os
import secrets
from pathlib import Path
import subprocess
import tempfile
import network


def clock_rows(raw):
    # Store only wall-clock fields, never message text or credentials.
    import re
    return [line[:19].decode("ascii") for line in raw.splitlines()
            if re.match(rb"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d (DEBUG|INFO|WARNING|ERROR) ",line)]


def collect(launcher):
    rows=[]
    with network.run() as work:
        root=Path(work)
        network.blob=network.JPEG[:2]+b"\xff\xfe\x00\x22"+secrets.token_bytes(32)+network.JPEG[2:]
        digest=hashlib.sha256(network.blob).hexdigest()

        def run(mode, flags):
            network.mode=mode
            network.calls.clear()
            with tempfile.TemporaryDirectory(dir=root) as directory:
                dest=Path(directory)
                for d in ("out","route"):
                    (dest/d).mkdir(mode=0o700)
                if mode=="two":
                    (dest/"out"/"asset.original").write_bytes(network.blob)
                argv=[launcher,"gateway","--allow-loopback","--session",root/"session","-u","alice",*flags]
                p=subprocess.run(argv,cwd=dest,input=network.probes(),capture_output=True,text=True,timeout=90 if mode=="indexing" else 12)
                assert network.secret not in p.stdout+p.stderr and network.second not in p.stdout+p.stderr
                assert len(p.stdout)+len(p.stderr)<512
                calls=[]
                for path,auth,span in network.calls:
                    assert auth=="Bearer "+network.secret
                    calls.append([path.partition("?")[0],span])
                files=[]
                for f in sorted(dest.rglob("*")):
                    assert not f.is_symlink()
                    if f.is_file():
                        raw=f.read_bytes()
                        assert network.secret.encode() not in raw
                        if f.name.startswith("."):
                            continue
                        if f.name.endswith(".dated.jpg"):
                            start=raw.index(b"Exif\0\0")
                            end=start-2+int.from_bytes(raw[start-2:start],"big")
                            assert b"1970:01:01 00:00:00" in raw[start:end] and raw[:start-4]+raw[end:]==network.blob
                            value="dated"
                        elif f.suffix==".xmp":
                            from xml.etree import ElementTree
                            ElementTree.fromstring(raw)
                            value="xml"
                        else:
                            value=hashlib.sha256(raw).hexdigest()
                            assert value==digest
                        files.append([str(f.relative_to(dest)),value])
                return [secrets.token_hex(16),flags,p.returncode,hashlib.sha256(p.stdout.encode()).hexdigest(),
                        hashlib.sha256(p.stderr.encode()).hexdigest(),calls,files,clock_rows(p.stdout.encode())]

        def compare(mode,base,extra):
            left=run(mode,base)
            right=run(mode,base+extra)
            assert right[2]==0 and left[2:]!=right[2:],(mode,extra,right[2])
            rows.append([mode,left,right])

        for mode,base,extra in experiments():
            compare(mode,base,extra)
        info=[]
        for flag in ("--help","--version"):
            trials=[]
            other="--version" if flag=="--help" else "--help"
            for args in ([],[flag],[other,flag]):
                network.calls.clear()
                with tempfile.TemporaryDirectory(dir=root) as folder:
                    trial=subprocess.run([launcher,"gateway",*args],cwd=folder,stdin=subprocess.DEVNULL,
                        capture_output=True,timeout=10,env=dict(os.environ,COLUMNS="80",LC_ALL="C",NO_COLOR="1"))
                    assert not network.calls and not list(Path(folder).iterdir())
                    trials.append([secrets.token_hex(16),args,trial.returncode,hashlib.sha256(trial.stdout).hexdigest(),
                                   hashlib.sha256(trial.stderr).hexdigest(),len(network.calls),len(list(Path(folder).iterdir()))])
            info.append(trials)
    import gateway_pairs
    return dict(blob=digest,comparisons=rows,info=info,paired=gateway_pairs.collect(launcher))


def experiments():
    trials=[]
    def compare(mode,base,extra):
        trials.append((mode,base,extra))
    target=["--directory","out"]
    names=target+["--only-print-filenames"]
    for mode,extra in (
        ("live",["--skip-live-photos"]),("live",["--skip-photos"]),
        ("video",["--skip-videos"]),("screen",["--skip-screenshots"]),
        ("live",["--live-photo-mov-filename-policy","suffix"]),
        ("live",["--live-photo-directory","route"]),("video",["--video-directory","route"]),
        ("screen",["--screenshot-directory","route"]),("raw",["--align-raw","original"]),
        ("raw",["--size","alternative"]),("live",["--recent","0"]),("live",["--folder-structure","none"]),
        ("live",["--exclude-filename","*.original"]),("ok",["--file-match-policy","name-id7"]),
        ("ok",["--skip-created-before","2001-01-01"]),("ok",["--skip-created-after","1970-01-01"]),
    ):
        compare(mode,names,extra)
    compare("live",names,["--live-photo-size","medium"])
    compare("subset",names,["--album","Park"])
    compare("secondary",["--list-albums"],["--library","SharedSync"])
    compare("ok",names+["--size","thumb"],["--force-size"])
    for flag in ("--set-exif-datetime","--dry-run","--only-print-filenames","--xmp-sidecar","--xmp-sidecar-only"):
        compare("ok",target,[flag])
    compare("indexing",target,["--ignore-indexing-state"])
    compare("two",names+["--folder-structure","none"],["--until-found","1"])
    compare("ok",[],target)
    for flag in ("--auth-only","--list-libraries","--list-albums"):
        compare("live",[],[flag])
    return trials
