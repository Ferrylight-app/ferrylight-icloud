"""Noninteractive mobile command attempts, including unavailable positive paths."""
from pathlib import Path
import json
import os
import re
import subprocess
import tempfile
from observations import MOBILE,observation,save,invocation


def cases():
    commands={
        "session":(["session","login"],["session","login","--unexpected"]),
        "login":(["login","snapshot"],["login","unexpected","extra"]),
        "contract":(["contract-check","--session","snapshot"],["contract-check","--session"]),
        "contract-upload":(["contract-check","--session","snapshot","--upload","media"],
                           ["contract-check","--session","snapshot","--upload","empty"]),
        "fixtures":(["fixtures","sample"],["fixtures","blocked"]),
        "large-video":(["fixtures","sample","--write-big-video","1"],["fixtures","sample","--write-big-video","-1"]),
    }
    for key in ("albums","storage","people","relogin"):
        commands[key]=(["live-check","--"+key],["live-check","--"+key,"unexpected"])
    for key,flag,values in (("album-create","album-create",["folder","Summer"]),
                            ("album-add","album-add",["album","first","second"]),
                            ("since","album-create",["folder","Summer","1700000000"]),
                            ("write","write",["media"])):
        commands[key]=(["live-check","--"+flag,*values],["live-check","--"+flag,"not-a-directory"] if key=="write"
                       else ["live-check","--"+flag])
    return {key+"."+kind:args for key,pair in commands.items()
            for kind,args in zip(("success","error"),pair,strict=True)}


def invoke(command,args,restrict=None,proof=None):
    with tempfile.TemporaryDirectory() as work:
        root=Path(work)
        (root/"empty").mkdir()
        (root/"media").mkdir()
        (root/"media"/"one.jpg").write_bytes(b"synthetic")
        (root/"blocked").write_bytes(b"private-sentinel")
        p=subprocess.run([*command,*args],cwd=work,env={"HOME":work,"PATH":"/usr/bin:/bin","TZ":"UTC"},
                         preexec_fn=restrict,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
        assert (root/"blocked").read_bytes()==b"private-sentinel"
        assert not (root/"snapshot").exists() and not list((root/"empty").iterdir())
        assert (root/"media"/"one.jpg").read_bytes()==b"synthetic"
        effects=[]
        out=p.stdout
        if (root/"sample").exists():
            import datetime
            assert args==["fixtures","sample"]
            name=out.decode().strip()
            assert re.fullmatch(r"ferrylight-live-[0-9]{8}-[0-9]{6}\.jpg",name)
            stamp=datetime.datetime.strptime(name,"ferrylight-live-%Y%m%d-%H%M%S.jpg").replace(tzinfo=datetime.timezone.utc)
            assert int((root/"sample"/"capture-epoch").read_text())==int(stamp.timestamp())-86400
            assert sorted(x.name for x in (root/"sample").iterdir())==["capture-epoch",name]
            raw=(root/"sample"/name).read_bytes()
            if proof is not None:
                import base64
                from mobile_contract import decode_tiles
                decode_tiles(raw)
                proof.update(bytes=(root/"sample"/name).stat().st_size,created=int(stamp.timestamp()),
                             epoch=int((root/"sample"/"capture-epoch").read_text()),data=base64.b64encode(raw).decode())
            # Compare container size and dimensions as well as EXIF presence.
            marker=raw.index(b"\xff\xc0")
            effects=["capture-epoch",-86400,"jpeg",len(raw),raw[marker+5:marker+9].hex(),b"Exif\0\0" in raw]
            out=re.sub(rb"[0-9]{8}-[0-9]{6}",b"$TIME",out)
        return observation((p.returncode,out,p.stderr,effects))


def check(binary):
    golden=json.loads(Path("tests/mobile_pairs.json").read_bytes())
    assert golden["source"]==MOBILE and golden["commands"]==cases()
    for key,args in cases().items():
        trial=invocation(["--mobile",*args],"offline-media")
        proof={}
        value=invoke([str(Path(binary).resolve()),"--mobile"],args,proof=proof)
        assert bool(proof)==(key=="fixtures.success")
        if key in json.loads(Path("tests/mobile_positive.json").read_bytes())["rows"]:
            # Retain the old refusal as an additional independent, mandatory check.
            assert value==golden["results"][key] and value["code"]!=0,key
            continue
        save(dict(group="mobile_cli",case=key,source=MOBILE,reference=golden["results"][key],candidate=value,**({"jpeg":proof} if proof else {})),golden["runs"][key],trial)
        if key.endswith(".error"):
            assert value["code"]!=0
