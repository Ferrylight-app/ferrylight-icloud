"""Private executor boundary. Never ship a transcript, adapter or reference binary."""
import json
import re
from mobile_dataset import CASES, digest, sha
from mobile_evidence import SOURCE, REFERENCE_SHA256, INPUTS, validate
from delivery import require

# Aggregates of two independent offline executions. Only the elapsed index
# timer is variable. A commitment is a check on a run, not proof it occurred.
ROOT = "248fae64e806d63ac6795e8b78dd4763cb19fee2d9832a7b74a0f6c7c27084e5"


def video(out,wire,state):
    """Report only fixed predicate names and bounded timing, never response text."""
    from mobile_dataset import media
    delays=re.findall(rb"gained location ([0-9]{1,6}) s",out)
    checks={
        "capture-date": b"capture date kept" in out,
        "initially-absent": b"no location" in out,
        "later-present": state.get("located") is True,
        "displayed-seconds": delays==[b"10"],
        "one-transfer": state.get("transfers")==[sha(media("late-video")[1])],
        "one-registration": type(state.get("commits")) is int and state.get("commits")==1 and wire.count(b"putAsset 200 ")==1,
        "cleanup": state.get("removed") is True and b"deletions arrived" in out,
    }
    failed=[k for k,v in checks.items() if not v]
    if failed:
        seconds=int(delays[0]) if len(delays)==1 else None
        raise ValueError(f"late-video predicates {failed}, displayed seconds {seconds}")


def reference(name, code, out, err, calls, wire, state, files, source, argv):
    require(type(code) is int and source == INPUTS[name] and argv == CASES[name])
    require(type(calls) is list and all(type(x) is str for x in calls))
    require(type(state) is dict)
    elapsed = None
    if name in ("summary", "write-metadata", "late-video"):
        timing, = re.findall(rb" in 6 pages, ([0-9]{1,8}) ms;", out)
        elapsed = int(timing)
        out = out.replace(b" in 6 pages, "+timing+b" ms;", b" in 6 pages, <elapsed> ms;")
        require(b"duplicate ids=2" in out and b"no fingerprint=3" in out)
        require(b"2 album members, 1 " in out and b"0 changed, 0 deleted" in out)
    if name in ("shape", "transport", "cut"):
        value = json.loads(out)
        require(list(value) == ["status","exitCode","step","reason","shape"])
        require(value["exitCode"] == code and value["step"] == "index")
    if name=="late-video":
        video(out,wire,state)
    if name=="write-metadata":
        require(b"capture date kept" in out and b"deletions arrived" in out)
        require(state["removed"] is True)
        require(b"location present" in out and b"409" in out and b"putAsset 409 " in wire)
    if name == "storage":
        require(out.count(b"used 42 of 1000000 bytes") == 2 and out.count(b"PHOTO=42") == 2)
        require(out.count(b"family members 1 (42 bytes)") == 2)
    if name == "albums":
        require(b"none  2  1  1" in out and calls[-1].endswith("/records/lookup"))
    if name == "people":
        require(b"manualSortOrder: INT64" in out and b"personRef: REFERENCE" in out and b"names CPLPerson" in out)
    if name == "help":
        require(all(k in out for k in (b"Usage:",b"session",b"contract-check",b"live-check",b"fixtures")))
    return dict(code=code, stdout=sha(out), stderr=sha(err), input=source, command=digest(argv),
                files=files, effects=digest(state), routes=digest(calls), wire=sha(wire)), elapsed


def commitment(rows):
    return digest([SOURCE, REFERENCE_SHA256, rows])


def compare(report, direct, rows):
    """Call only with fresh rows from the authorized offline harness."""
    native = validate(report, direct)
    require(set(rows) == set(native) and commitment(rows) == ROOT)
    result = {}
    for name, row in rows.items():
        candidate = native[name]
        for field in ("input","code","files","effects"):
            require(row[field] == candidate[field])
        if name in ("shape","transport","cut","pipeline"):
            require(row["stdout"] == candidate["stdout"])
        if name != "terminal":
            require(row["stderr"] == candidate["stderr"])
        result[name] = digest([direct["revision"],direct["archive"],direct["program"],direct["run"],
                               direct["attempt"],SOURCE,REFERENCE_SHA256,name,row,candidate])
    return result


def execute(report, direct, adapter, required):
    """Invoke an operator-provided trusted runner in the private lab only.

    The runner observes the child and its isolated peer. There is deliberately
    no environment-selected command or file of successful answers in public CI.
    """
    import secrets
    from mobile_dataset import dataset, media, EPOCH
    from pathlib import Path
    from tempfile import TemporaryDirectory
    import os
    import time
    native = validate(report, direct)
    require(set(required) == set(native)-{"cut", "late-video"})
    require(adapter.source == SOURCE and sha(adapter.jar.read_bytes()) == REFERENCE_SHA256)
    rows, observations = {}, {}
    for name, candidate in native.items():
        key = secrets.token_hex(16)
        model = dataset(name)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root/"media"
            folder.mkdir(mode=0o700)
            filename, payload = media(name)
            (folder/filename).write_bytes(payload)
            (folder/"capture-epoch").write_text(str(EPOCH))
            for path in folder.iterdir():
                os.utime(path, (EPOCH, EPOCH))
            def manifest():
                entries = {}
                for path in folder.iterdir():
                    require(path.is_file() and not path.is_symlink() and path.stat().st_mtime == EPOCH)
                    entries["media/"+path.name] = sha(path.read_bytes())
                return digest(entries)
            before = manifest()
            started = time.monotonic()
            run = adapter.launch(root, key, model)
            seconds = time.monotonic()-started
            require(before == manifest() == candidate["files"])
            require(run["id"] == key and run["input"] == digest(model) == candidate["input"])
            require(run["jar"] == REFERENCE_SHA256 and run["source"] == SOURCE)
            require(name != "late-video" or seconds >= 10)
            if name == "terminal":
                require(digest(run["pty"]) == digest(dict(empty=True, echo=[True,False,False,True],
                            savedMode=0o600, reopened=0, routes=["validate","query","lookup","lookup","thumb"])))
            row, elapsed = reference(name, run["code"], run["stdout"], run["stderr"], run["calls"],
                                     run["wire"], run["state"], before, run["input"], run["argv"])
            rows[name] = row
            observations[name] = dict(id=key, installed=candidate["id"], elapsedMs=elapsed,
                                      stdout=sha(run["stdout"]), stderr=sha(run["stderr"]), reference=row)
    links = compare(report, direct, rows)
    require(sha(adapter.jar.read_bytes()) == REFERENCE_SHA256)
    return {name:dict(obs, binding=digest([links[name], obs])) for name,obs in observations.items()}
