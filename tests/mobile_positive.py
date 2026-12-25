"""Fresh disposable-vault commands against recorded interactive CLI observations."""
import json
import os
from pathlib import Path
import subprocess
from observations import invocation, observation, save, MOBILE


def run(key, binary, args, suffix, payload=b""):
    """Match logical profile/directory operands without exporting a temporary path."""
    golden=json.loads(Path("tests/mobile_positive.json").read_bytes())["rows"][key+".success"]
    assert suffix[0]=="-u" and suffix[2]=="--test-ca" and len(suffix)==4
    concrete=["--mobile",*args,*suffix]
    normalized=list(args)
    if normalized[-1]=="--confirm-write":
        normalized.pop()
    if key in ("contract","contract-upload","login","large-video"):
        slot=1 if key=="login" else 2
        assert normalized[slot]==suffix[1]
        normalized[slot]="snapshot"
    if key in ("contract-upload","write","large-video"):
        assert Path(normalized[-1]).is_dir()
        normalized[-1]="media"
    assert normalized==golden["args"]
    canonical=["--mobile",*normalized]
    if args[-1]=="--confirm-write":
        canonical.append("--confirm-write")
    canonical.extend(["-u","$PROFILE","--test-ca","$CA"])
    inputs=["interactive-synthetic-v1",normalized]
    if key=="large-video":
        from observations import digest
        inputs.append(digest((Path(args[-2])/"sample.mp4").read_bytes()))
    trace=invocation(canonical,inputs)
    cmd=[binary,*concrete]
    p=subprocess.run(cmd,input=payload,capture_output=True,timeout=20)
    assert p.args==cmd and p.returncode==0,key
    return p,(key,golden,trace)


def restored(calls):
    # Only the HTTPS server appends requests, after checking the exact
    # scoped session cookie. A failed command cannot be recorded by run().
    return any(action=="private/zones/list" for action,_ in calls)


def record(result,context,*,restore,session=False,media=0,upload=0,modify=0,content=None):
    key,entry,trace=context
    effects=dict(session=session,restore=restore,range=media,upload=upload,modify=modify)
    assert type(restore) is bool
    if content is not None:
        effects["sha256"]=content
    value=observation((result.returncode,result.stdout,result.stderr,effects))
    save(dict(group="mobile_cli",case=key+".success",source=MOBILE,reference=entry["result"],candidate=value,observed=effects),
         entry["run"],trace)


def active():
    return os.environ.get("COMPARE_REFERENCE")=="1" and bool(os.environ.get("FL_COMPARISONS"))
