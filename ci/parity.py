"""Recompute coverage from individual observations in the anchored preview."""
import hashlib
import re
from pathlib import Path
from observations import MOBILE, UPSTREAM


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


def cases(root,decode,sha):
    rows=[decode(line) for line in (root/"comparisons.jsonl").read_bytes().splitlines()]
    require(bool(rows))
    raw=Path("tests/mobile_reference.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest()=="7749f91d3d6ddedc3513ff16e52d933f17617efe9d92de14665de26159f574e3")
    oracle=decode(raw)
    require(oracle["source"]==MOBILE and len(oracle["rows"])==60)
    for row in rows:
        require(type(row) is dict and row.pop("revision",None)==sha)
        if row["group"]=="mobile_cli" and row["case"].startswith("argv."):
            require(row["reference"]==oracle["rows"][int(row["case"][5:])]["result"])
    return qualify(rows,True)
