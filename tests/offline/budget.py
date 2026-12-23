"""Recompute every series from the anonymous JSON copied from Offline Check."""
import json
import statistics as stats
import sys
import re
from pathlib import Path

BASE = "781d0d9e6de5c9c14fc67b740839247524f35e2a"
METRICS = ("p50_ns","p95_ns","p99_ns","pages_per_second")
LIMIT = 0.10 + 1e-12


def require(ok):
    if not ok:
        raise ValueError("invalid device report")


def unique(items):
    result=dict(items)
    require(len(items)==len(result))
    return result


def metrics(values):
    require(type(values) is list and len(values)==200)
    require(all(type(v) is int and 0<v<=60_000_000_000 for v in values))
    ordered=sorted(values)
    return ordered[99],ordered[189],ordered[197],2e11/sum(values)


def evaluate(series,number):
    require(type(series) is list and len(series)==36)
    results={}
    for k,name in enumerate(("control","candidate","repeat")):
        pairs=[]
        for i in range(6):
            index=k*12+i*2
            left,right=series[index:index+2]
            if (i+number)%2:
                left,right=right,left
            require(left[0]=="A" and right[0]==("A" if k==0 else "B"))
            require(len(left)==len(right)==2)
            pairs.append((metrics(left[1]),metrics(right[1])))
        summary={}
        for idx,key in enumerate(METRICS):
            a=[x[idx] for x,y in pairs]
            b=[y[idx] for x,y in pairs]
            changes=[y/x-1 for x,y in zip(a,b)]
            delta=stats.median(changes)
            summary[key]=dict(left=stats.median(a),right=stats.median(b),delta=delta,
                              mad=stats.median(abs(x-delta) for x in changes),
                              cv=max(stats.pstdev(x)/stats.mean(x) for x in (a,b)))
        results[name]=summary
    noisy=[]
    worse=[]
    for key in METRICS:
        control=results["control"][key]
        if max(abs(control["delta"]),control["mad"],control["cv"])>LIMIT:
            noisy.append("A/A "+key)
        ab=[results[r][key] for r in ("candidate","repeat")]
        if any(max(m["mad"],m["cv"])>LIMIT for m in ab):
            noisy.append("A/B "+key)
        losses=[m["delta"]*(-1 if key=="pages_per_second" else 1)>LIMIT for m in ab]
        if all(losses):
            worse.append(key)
        elif any(losses):
            noisy.append("inconsistent "+key)
    return dict(status="inconclusive" if noisy else "regression" if worse else "pass",
                noisy=noisy,losses=worse,metrics=results)


def audit(data,revision,abi):
    require(re.fullmatch("[a-f0-9]{40}",revision) and abi in ("arm64-v8a","x86_64"))
    require(set(data)=={"base","revision","version","abi","warmup","samples","series","peakKiB","memory"})
    require(all(type(data[k]) is int for k in ("version","warmup","samples")))
    require(data["base"]==BASE and data["revision"]==revision and data["version"]==2 and data["abi"]==abi)
    require(data["warmup"]==50 and data["samples"]==200 and type(data["peakKiB"]) is int and data["peakKiB"]>0)
    require(type(data["series"]) is list and len(data["series"])==3)
    memory=data["memory"]
    require(type(memory) is dict and set(memory)=={"A","B"})
    for record in memory.values():
        require(type(record) is dict and set(record)=={"beforeKiB","peakKiB","calls"})
        require(all(type(v) is int for v in record.values()))
        require(record["calls"]==250 and 0<record["beforeKiB"]<=record["peakKiB"])
    results=[evaluate(row,i) for i,row in enumerate(data["series"])]
    states=[x["status"] for x in results]
    status="inconclusive" if "inconclusive" in states else "regression" if "regression" in states else "pass"
    return dict(status=status,revision=revision,abi=abi,shared_peak_KiB=data["peakKiB"],isolated=memory,series=results)


if __name__=="__main__":
    path=Path(sys.argv[1])
    require(path.stat().st_size<=1048576)
    result=audit(json.loads(path.read_bytes(),object_pairs_hook=unique),Path("REVISION").read_text().strip(),sys.argv[2])
    print(json.dumps(result,indent=2))
    sys.exit({"pass":0,"inconclusive":2,"regression":1}[result["status"]])
