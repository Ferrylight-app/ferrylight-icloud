"""Recompute coverage from individual observations in the anchored preview."""
import hashlib
import re
from pathlib import Path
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


def qualify(rows,verbose=False):
    matrix=required()
    seen={key:set() for key in matrix}
    mismatches={key:set() for key in matrix}
    reasons={key:{} for key in matrix}
    for row in rows:
        require(type(row) is dict and set(row)=={"group","case","source","reference","candidate"})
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
        if (row["candidate"]!=ref or key.endswith(".error") and not ref["code"]
                or key.endswith(".success") and ref["code"]):
            mismatches[group].add(key)
            fields=sorted(k for k in ref if row["candidate"][k]!=ref[k])
            reasons[group][key]=fields or ["unexpected status"]
    if verbose:
        for group,keys in matrix.items():
            print(group,"observed",len(seen[group]),"missing",len(keys-seen[group]),
                  "different",len(mismatches[group]))
            print("Absent",group,sorted(keys-seen[group]))
            for key,fields in sorted(reasons[group].items()):
                print("Mismatch",group,key,",".join(fields))
    return ["parity_"+g for g in matrix if seen[g]==matrix[g] and not mismatches[g]]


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
        if row["group"]=="mobile_cli":
            args,result,record=oracle[key]
            require(row["reference"]==result and runs[0]==record)
            require(record["argv"]==fingerprint(args) and runs[1]["argv"]==fingerprint(["--mobile",*args]))
    return qualify(rows,True)
