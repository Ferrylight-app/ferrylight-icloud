"""Strict CLI equivalence is a separate condition from per-option effects."""
from delivery import require
from option_matrix import FLAGS, digest
from policy_edges import ITEMS, cases
import re


def edges(rows, installed):
    it=iter(rows)
    count=0
    for reason,body,keys,i in cases():
        # A refusal and a confirmed continuation are distinct outcomes. Validate
        # the complete request/write history before comparing the two clients.
        require(count<len(rows))
        prior=rows[count]["before"]
        full={k+".JPG":digest(ITEMS[k]) for k in keys}
        require(prior==(full if installed else {}))
        preloaded=bool(installed)
        fatal=reason=="other" or installed and reason in ("empty","cut","null")
        tail=keys[i+1:] if fatal else []
        steps=["first","stale","repeat"] if installed else ["first","repeat"]
        if installed and tail: steps.extend(["replan","resume"])
        for step in steps:
            row=next(it,None)
            count+=1
            require(isinstance(row,dict))
            first=step=="first"
            resumed=step==steps[-1]
            copied=keys if preloaded or resumed or not fatal else keys[:i+1]
            changed=keys[:i]+([] if fatal and not resumed else keys[i+1:])
            requests=([200]*i+[409]+([] if fatal else [200]*(len(keys)-i-1)) if first else
                      [200]*len(tail) if resumed else [])
            require(type(row.get("status")) is int and type(row.get("signal")) is int)
            require(type(row.get("requests")) is list and all(type(code) is int for code in row["requests"]))
            require(type(row.get("position")) is type(row.get("size")) is int)
            require(re.fullmatch("[0-9a-f]{64}",row["stdout"]) and row["stderr"]==digest(b""))
            require(row==dict(before=prior,reason=reason,size=len(keys),position=i,step=step,body=digest(body),
                              status=int(first and fatal or step=="stale" or
                                         installed and step=="repeat" and reason!="retry"),
                              signal=0,stdout=row["stdout"],stderr=digest(b""),
                              writes=sorted(changed),files={k+".JPG":digest(ITEMS[k]) for k in copied},requests=requests))
            prior=row["files"]
    require(next(it,False) is False and len(rows)==count)


def differences(reports,policies,effects,automation):
    # Call only after option_audit.check. A gateway expectation is not a
    # second executable. Hash equality alone cannot qualify missing trials.
    import gateway_audit
    gaps=gateway_audit.compare(reports[0]["gateway"],effects["paired"])
    for installed,report in enumerate(policies):
        edges(report["edges"],installed)
    return compare_observations(reports,policies,effects,automation,gaps)


def compare_observations(reports,policies,effects,automation,gaps):
    require(set(reports[0]["fresh"])==set(reports[1]["fresh"]))
    for flag,old,new in zip(("help","version"),reports[0]["info"],effects["info"],strict=True):
        if any(a[1:]!=b[1:] for a,b in zip(old,new,strict=True)):
            gaps[flag]="information streams"
    for n,(old,new) in enumerate(zip(*(report["tty"] for report in reports),strict=True)):
        for field in ("status","out","err","files","progress"):
            if old[field]!=new[field]:
                gaps[f"terminal/{n}/{field}"]="differs"
    for name in reports[0]["fresh"]:
        for n,(old,new) in enumerate(zip(*(report["fresh"][name] for report in reports),strict=True)):
            fields=[k for k in ("argv","status","out","err","ui","mail") if old.get(k)!=new.get(k)]
            if fields: gaps[f"fresh/{name}/{n}"]=",".join(fields)
            if "reopen" in old:
                fields=[k for k in ("argv","status","out","err","ui") if old["reopen"][k]!=new["reopen"][k]]
                if fields: gaps[f"fresh/{name}/{n}/reopen"]=",".join(fields)
    a,b=[r["cases"]["notification-retry"] for r in automation]
    if len(a[0]["mail"])!=len(next(row for row in b if row["step"]=="retry")["mail"]):
        gaps["smtp/451"]="attempts per invocation"
    left,right=[r["cases"] for r in reports]
    require(set(left)==set(right)==set(FLAGS))
    for name in sorted(FLAGS):
        require(len(left[name])==len(right[name])==2)
        for side,(a,b) in enumerate(zip(left[name],right[name],strict=True)):
            require(a["source"]==b["source"] and a["argv"]==b["argv"])
            diff=[field for field in ("status","err","files","mail") if a[field]!=b[field]]
            if a["raw"]!=b["out"]: diff.append("stdout")
            if diff: gaps[f"{name}/{side}"]=",".join(diff)
    return public_differences(policies,automation,gaps)


def grant(qualified,unresolved,gaps):
    require(len(qualified)+len(unresolved)==35)
    return not unresolved and not gaps


def public(rows,installed,seen):
    from public_backup import ARGV,source
    require(type(rows) is list and len(rows)==72)
    it=iter(rows)
    query="CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted"
    for reason,body,keys,i in cases():
        prior={}
        for step in ("first","repeat","off"):
            row=next(it)
            require(type(row) is dict)
            ident=row["id"]
            require(re.fullmatch("[0-9a-f]{32}",ident) and ident not in seen)
            seen.add(ident)
            first=step=="first"
            off=step=="off"
            fatal=first and reason=="other"
            selected=keys[:i+1] if fatal else keys
            pending=selected if first or off else keys[i+1:] if reason=="other" else []
            trace=(["libraries","pages"] if installed else ["validate/com","list","CheckIndexingState",
                   "count-CPLAssetByAssetDateWithoutHiddenOrDeleted",query])
            requests=[]
            for k in pending:
                trace.append("media-"+k if installed else k)
                if off:continue
                conflict=k==keys[i]
                requests.append(409 if conflict else 200)
                trace.append(("conflict-" if conflict else "modify-")+("" if installed else "p")+k)
                if installed and not (fatal and conflict):trace.append("pages")
                if not installed and conflict and reason=="cut":trace.extend(trace[:5])
            if not installed and first and reason in ("object","empty","null"):trace.append(query)
            if not installed and not fatal:trace.append(query)
            require(all(type(row[k]) is int for k in ("status","signal","position","size")))
            require(all(type(code) is int for code in row["requests"]))
            require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("stdout","stderr")))
            require(row["stdout"]!=digest(b""))
            if not installed or not fatal: require(row["stderr"]==digest(b""))
            require(row==dict(id=ident,source=source(reason,keys,i,step),argv=ARGV[:-1] if off else ARGV,
                              trace=trace,step=step,reason=reason,size=len(keys),position=i,body=digest(body),
                              status=int(fatal),signal=0,stdout=row["stdout"],stderr=row["stderr"],
                              requests=requests,writes=[] if off else sorted(k for k in selected if k!=keys[i]),
                              before={} if off else prior,files={k+".JPG":digest(ITEMS[k]) for k in selected}))
            prior=row["files"]


def public_differences(policies,automation,gaps):
    seen=set()
    for installed,p in enumerate(policies):public(p["public"],installed,seen)
    for left,right in zip(*(p["public"] for p in policies),strict=True):
        fields=[k for k in left if k not in ("id","trace") and left[k]!=right[k]]
        if fields:gaps["409/{reason}/{size}/{position}/{step}".format(**left)]=",".join(sorted(fields))
    for installed,a in enumerate(automation):
        require(len(a["smtp"])==4)
        for r in a["smtp"]:
            require(r["id"] not in seen)
            seen.add(r["id"])
    for left,right in zip(*(a["smtp"] for a in automation),strict=True):
        require(left["source"]==right["source"] and left["step"]==right["step"])
        fields=[k for k in ("argv","status","signal","out","err","wire") if left[k]!=right[k]]
        if fields:gaps["smtp/"+left["step"]]=",".join(fields)
    return gaps
