"""Additional installed comparisons, consumed only from anchored job outputs."""
from pathlib import Path
import hashlib
import json
import re
import option_contract as options
import operation_contract as operation
from functools import cache

MOBILE = "commands.mobile_cli"
OPTIONS = "commands.options"
AUTOMATION = "commands.automation"
ANDROID = "integration.android_cloud_uniffi"
# Ordered effects are required in addition to the complete base validator.
# No optional producer may replace the installed Direct/gateway or SDK checks.
EXTRA = {
    MOBILE: {
        "storage": "validate quota categories free family full",
        "albums": "validate snapshot relations visible missing",
        "people": "validate people field-types references formats",
        "summary": "snapshot pagination duplicate fingerprint counts albums delta",
        "shape": "validate query schema type-change reject no-write",
        "transport": "validate query 503 body-cut reject no-write",
        "write-metadata": "reserve transfer register delta original date location cleanup",
        "help": "usage stdout stderr",
        "terminal": "pty prompt no-echo secret-service reopen",
        "pipeline": "stdin consent stdout stderr redacted",
    },
    AUTOMATION: {
        "multi-sync": "profile-a download profile-b denied profile-c download resume",
        "providers": "keyring unavailable prompt mfa trust reopen",
        "web-login": "loopback csrf password mfa restore logout",
        "watch-sync": "download interval delta interrupt restart no-duplicate",
        "notification-retry": "smtp tls failure delay retry delivered owner-isolated",
    },
    ANDROID: {
        "session": "aar uniffi keystore login challenge restart restore",
        "rejection": "aar uniffi challenge trust-denied no-session",
        "data": "aar uniffi snapshot delta download digest cancel restart",
        "write": "aar uniffi reserve upload readback conflict no-duplicate",
        "isolation": "aar uniffi switch denied local-logout no-session",
    }
}
SOURCE={MOBILE:"6cc05a48c0224d1d80d6fbcc3aee131a13fba2af",ANDROID:"6cc05a48c0224d1d80d6fbcc3aee131a13fba2af",
        OPTIONS:"7c6eb78437be996e15adb8716e23d187387dc518",AUTOMATION:"7c6eb78437be996e15adb8716e23d187387dc518"}
FILES={"preview":"commands-extra.json","platform":"android-extra.json"}


@cache
def option_schema():
    return {flag:item for group in json.loads(Path("clients/options.json").read_text()).values()
            for item in group for flag in item["flags"] if flag.startswith("--")}


def requirements(effects):
    # Call only after delivery.option_effects checked both sides and 31 exact scripts.
    flags={next(k for k in row["flags"] if k.startswith("--"))
           for group in json.loads(Path("clients/options.json").read_text()).values() for row in group}
    checked={right[1][len(left[1])] for _,left,right in effects["comparisons"]}
    if len(flags)!=66 or len(checked)!=31 or not checked<=flags:
        raise ValueError("unverified option set")
    remaining=flags-checked
    if remaining!={"--"+name for name in set(options.SCENARIOS)|options.INFO}:
        raise ValueError("unmapped option")
    return {**EXTRA,OPTIONS:{k:options.SCENARIOS.get(k[2:],("","")) for k in sorted(remaining)}}


def digest(row):
    return hashlib.sha256(json.dumps(row,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()


def validate(key, name, steps, row, identity, artifact, used):
    # Reference and installed observer record the same normalized result on
    # fresh inputs. Wire, filesystem and streams are independently required.
    def require(ok):
        if not ok:
            raise ValueError(name)
    require(set(row)=={"identity","source","artifact","case","input","reference","actual","observations"})
    require(row["source"]==SOURCE[key] and row["identity"]==identity and row["artifact"]==artifact and row["case"]==name)
    require(re.fullmatch("[0-9a-f]{64}",row["input"]) and row["input"] not in used)
    used.add(row["input"])
    ref,actual=row["reference"],row["actual"]
    observer=row["observations"]
    require(len(ref)==len(actual)==len(observer)==(2 if key==OPTIONS else 1))
    for side,(a,b,o) in enumerate(zip(ref,actual,observer,strict=True)):
        for run in (a,b):
            require(set(run)=={"id","input","argv","code","stdout","stderr","events","files"})
            require(re.fullmatch("[0-9a-f]{32}",run["id"]) and run["id"] not in used)
            used.add(run["id"])
            require(run["input"]==row["input"] and type(run["code"]) is int)
            require(all(re.fullmatch("[0-9a-f]{64}",run[k]) for k in ("stdout","stderr","files")))
            require(isinstance(run["argv"],list) and all(re.fullmatch(r"[-a-z0-9_]+",v) for v in run["argv"]))
            require(isinstance(run["events"],list) and all(isinstance(e,str) for e in run["events"]))
        require({**a,"id":b["id"]}==b)
        require(not any(v in ("--test-operation","--test-ca") for v in b["argv"]))
        receipt=dict(id=b["id"],input=b["input"],events=b["events"],files=b["files"],
                     binding=digest([identity,artifact,key,name,b]))
        if key==OPTIONS:
            code,out,err,events=options.expected(name,side)
            require((b["code"],b["stdout"],b["stderr"],b["events"])==(code,out,err,events))
            channels=options.probes(events)
            require(b["files"]==digest(channels["disk"]))
            receipt["channels"]=channels
            if name[2:] in options.INFO:
                require(b["argv"]==["gateway"]+([name] if side else []))
        else:
            source,argv,code,out,err,channels=operation.contract(key,name,digest)
            require(row["input"]==source and b["argv"]==argv and b["events"]==steps.split())
            require((b["code"],b["stdout"],b["stderr"],b["files"])==(code,out,err,digest(channels["files"])))
            receipt["observers"]=[operation.observers(identity,artifact,key,name,r,channels,digest) for r in (a,b)]
        require(o==receipt)
    if key==OPTIONS:
        base,candidate=actual
        require(name not in base["argv"] and candidate["argv"] in
                [base["argv"]+[name],base["argv"]+[name,"_"]])
        option=option_schema()[name]
        suffix=[name] if option.get("action")=="store_true" else [name,"_"]
        require(candidate["argv"]==base["argv"]+suffix and base["argv"] and
                base["argv"][0] in ("gateway","direct","sync"))
        require(any(base[k]!=candidate[k] for k in ("stdout","stderr","files","events")))


def evaluate(required, reports, identity, artifacts):
    accepted=set()
    missing={}
    used=set()
    if set(reports)-set(required):
        raise ValueError("unexpected delivery group")
    for key, scenarios in required.items():
        rows=reports.get(key,{})
        if not isinstance(rows,dict) or set(rows)-set(scenarios):
            raise ValueError("unexpected delivery case")
        for name,steps in scenarios.items():
            try:
                validate(key,name,steps,rows[name],identity,artifacts[key],used)
            except (KeyError,ValueError,TypeError,IndexError):
                missing.setdefault(key,[]).append(name)
        if scenarios and key not in missing:
            accepted.add(key)
    return accepted,missing


def read(preview,platform,decode):
    reports={}
    for job,folder,keys in (("preview",preview,{MOBILE,OPTIONS,AUTOMATION}),("platform",platform,{ANDROID})):
        path=folder/FILES[job]
        if path.exists():
            data=decode(path.read_bytes())
            if not isinstance(data,dict) or set(data)-keys:
                raise ValueError("wrong delivery producer")
            reports.update(data)
    return reports
