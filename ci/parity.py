"""Recompute coverage from individual observations in the anchored preview."""
import diagnostics
import mobile_reports
import hashlib
import json
import re
from pathlib import Path
from outcomes import STAGES,expected,reached
from observations import MOBILE, UPSTREAM, fingerprint


def require(ok):
    if not ok:
        raise ValueError("invalid parity evidence")


def required():
    options=set()
    for line in Path("docs/options.md").read_text().splitlines()[7:]:
        aliases=line.split(" | ")[1].split()
        for alias in aliases:
            options.update(alias+"."+mode for mode in ("success","error"))
    options.update("conflict."+case for case in (
        "skip","watch-list","watch-auth","watch-print","video","screenshot","live","xmp",
        "delete-list","adoption","duplicate-owner","profile","nested","repeat"))
    options.update("engine."+str(i) for i in range(38))
    options.update("grid."+str(i) for i in range(216))
    mobile={"argv."+str(i) for i in range(60)}
    mobile.update(name+"."+mode for mode in ("success","error") for name in (
        "session","login","contract","contract-upload","albums","storage","people",
        "relogin","album-add","album-create","since","fixtures","write","large-video"))
    automation={name+"."+mode for mode in ("success","error") for name in (
        "smtp","smtp-auth","hook","providers","watch","retry","progress","cancel",
        "resume","status","activity","approval","mfa","expiry","restart","profiles")}
    return dict(mobile_cli=mobile,options=options,automation=automation)


def qualify(rows,verbose=False,verify_diagnostics=False):
    matrix=required()
    seen={key:set() for key in matrix}
    mismatches={key:set() for key in matrix}
    reasons={key:{} for key in matrix}
    for row in rows:
        require(type(row) is dict)
        validated=False
        if verify_diagnostics:
            group,key=row["group"],row["case"]
            if group=="mobile_cli" and key in mobile_reports.REPORTS|{mobile_reports.IMAGE}:
                mobile_reports.validate(row)
                if key==mobile_reports.IMAGE:
                    row.pop("jpeg")
                validated=True
            if group=="options" and key=="--version.success":
                require([row["reference"],row["candidate"]]==diagnostics.versions())
                validated=True
            if group=="automation" and key in diagnostics.TIMED:
                diagnostics.timed(row,row.pop("timing",None))
                validated=True
        shape={"group","case","source","reference","candidate"}
        staged=row.get("group")=="automation" and row.get("case") in STAGES
        require(set(row)==(shape|{"events"} if staged else shape))
        group,key=row["group"],row["case"]
        require(group in matrix and key in matrix[group] and key not in seen[group])
        require(row["source"]==(MOBILE if group=="mobile_cli" else UPSTREAM))
        seen[group].add(key)
        for side in ("reference","candidate"):
            value=row[side]
            require(type(value) is dict and set(value)=={"code","out","err","effects"})
            require(type(value["code"]) is int and 0<=value["code"]<=255)
            for name in ("out","err","effects"):
                require(re.fullmatch("[a-f0-9]{64}",value[name]))
        ref=row["reference"]
        code=expected(group,key)
        invalid=ref["code"]!=code if code is not None else key.endswith(".error") and not ref["code"]
        incomplete=False
        if staged:
            traces=row["events"]
            require(type(traces) is list and len(traces)==2 and
                    all(type(t) is list and all(type(v) is str for v in t) for t in traces))
            incomplete=not all(reached(key,t) for t in traces)
        different=row["candidate"]!=ref
        if verbose and different:
            print("Literal difference",group,key,sorted(k for k in ref if row["candidate"][k]!=ref[k]))
        if (different and not validated) or invalid or incomplete:
            mismatches[group].add(key)
            fields=sorted(k for k in ref if row["candidate"][k]!=ref[k])
            if invalid:
                fields.append("unexpected status")
            if incomplete:
                fields.append("phase mismatch")
            reasons[group][key]=fields
    if verbose:
        for group,keys in matrix.items():
            print(group,"observed",len(seen[group]),"missing",len(keys-seen[group]),
                  "different",len(mismatches[group]))
            print("Absent",group,sorted(keys-seen[group]))
            for key,fields in sorted(reasons[group].items()):
                print("Mismatch",group,key,",".join(fields))
    return ["parity_"+g for g in matrix if seen[g]==matrix[g] and not mismatches[g]]


def mobile_inputs(key,args):
    result=["interactive-synthetic-v1",args]
    if key=="large-video.success":
        from video_fixture import sample
        checksum=hashlib.sha256(sample()).hexdigest()
        require(checksum=="87af7ee73a7163f6543a443ee723de684538f9e969c71d651d1c6029748956d5")
        result.append(checksum)
    return result


def check_effects(key,effects,digest):
    require(type(effects) is dict)
    expected={"session","restore","range","upload","modify"}
    if key=="large-video.success":
        expected.add("sha256")
        require(effects.get("sha256")==mobile_inputs(key,[])[-1])
    require(set(effects)==expected)
    require(all(type(effects[k]) is bool for k in ("session","restore")))
    require(all(type(effects[k]) is int and 0<=effects[k]<=1024 for k in ("range","upload","modify")))
    raw=json.dumps(effects,sort_keys=True,allow_nan=False).encode()
    require(hashlib.sha256(raw).hexdigest()==digest)


def mobile_reference(decode):
    def pinned(name,expected):
        raw=Path("tests/"+name+".json").read_bytes()
        require(hashlib.sha256(raw).hexdigest()==expected)
        data=decode(raw)
        require(data["source"]==MOBILE)
        return data
    oracle=pinned("mobile_reference","089f72ba1c4af9cc76e89ced5c2e388a71fd80b950efe97e1f043e8e291bda17")
    more=pinned("mobile_pairs","f84c7bd5c716fcbe2b0ac2f4038738da277c5c88e116c8de3d755e4baf305543")
    entries={"argv."+str(i):(r["args"],r["result"],r["run"]) for i,r in enumerate(oracle["rows"])}
    entries.update({key:(args,more["results"][key],more["runs"][key]) for key,args in more["commands"].items()})
    positive=pinned("mobile_positive","d2d386a0539b5cafbc75d8705e95e1fa4d3b1817dcb9dcab3b339df8edc1ecec")
    require(positive["binary"]=="184e3809ce69ebdcb13653c81006c86ed8845ae87f9dfb9d97d96dab45672dee")
    require(positive["archive"]=="3e5a8486d4251fcf9220df6844f96da7645d3137af70d2f4ee453975974b9417")
    names="session login relogin storage people albums album-create since album-add contract contract-upload write large-video"
    require(set(positive["rows"])=={name+".success" for name in names.split()})
    for key,entry in positive["rows"].items():
        args=entry["args"]
        command="contract-upload.success" if key=="large-video.success" else key
        require(args==more["commands"][command] and entry["result"]["code"]==0)
        require(entry["run"]["inputs"]==fingerprint(mobile_inputs(key,args)))
        check_effects(key,entry["effects"],entry["result"]["effects"])
        entries[key]=(args,entry["result"],entry["run"])
    require(set(entries)==required()["mobile_cli"])
    return entries


def cases(root,decode,sha):
    rows=[decode(line) for line in (root/"comparisons.jsonl").read_bytes().splitlines()]
    require(bool(rows))
    oracle=mobile_reference(decode)
    launches=set()
    for row in rows:
        require(type(row) is dict and row.pop("binding",None)==fingerprint(row))
        require(row.pop("revision",None)==sha)
        runs=row.pop("runs")
        require(type(runs) is list and len(runs)==2)
        key=row["case"]
        for run in runs:
            require(type(run) is dict and set(run)=={"argv","inputs","execution","flags"})
            require(all(re.fullmatch("[a-f0-9]{64}",run[k]) for k in ("argv","inputs")))
            require(re.fullmatch("[a-f0-9]{32}",run["execution"]) and run["execution"] not in launches)
            launches.add(run["execution"])
            require(type(run["flags"]) is list and len(run["flags"])<=128 and
                    all(re.fullmatch("--?[a-z][a-z0-9-]{0,62}",flag) for flag in run["flags"]))
            if row["group"]=="options" and key.startswith("-"):
                require(key.split(".")[0] in run["flags"])
        require(runs[0]["inputs"]==runs[1]["inputs"])
        group=row["group"]
        if group=="mobile_cli":
            args,result,record=oracle[key]
            require(row["reference"]==result and runs[0]==record)
            canonical=["--mobile",*args]
            if record["inputs"]==fingerprint(mobile_inputs(key,args)):
                check_effects(key,row.pop("observed",None),row["candidate"]["effects"])
                if key.split(".")[0] in ("album-create","since","album-add","write","contract-upload","large-video"):
                    canonical.append("--confirm-write")
                canonical.extend(["-u","$PROFILE","--test-ca","$CA"])
                require(runs[1]["flags"]==[x for x in canonical if x.startswith("-")])
            require(record["argv"]==fingerprint(args) and runs[1]["argv"]==fingerprint(canonical))
    return qualify(rows,True,verify_diagnostics=True)
