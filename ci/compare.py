"""Public normalized projection. Keep every process and every sample, even on a noisy runner."""
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys

sys.path.insert(0, str(Path("tests").resolve()))
import paired
import jitter
import rust_tail
from performance import EXPECTED, REFERENCE, TEMPLATE, fixture

ORDER = ["rust", "kotlin", "binding", "icloudpd", "echo", "ping"]
FILES = ["candidate","libprojection_probe.so","host.jar","kotlin-stdlib.jar","json.jar","jna.jar"]


def require(ok):
    if not ok:
        raise ValueError("invalid cross-runtime evidence")


def controls(factor=1):
    page = Path("target/big.json").read_bytes()
    require(hashlib.sha256(page).hexdigest() == TEMPLATE)
    h = hashlib.sha256()
    for i in range(1100*factor):
        h.update(page.replace(b"z0000", f"z{i:04}".encode()))
    return dict(ping=hashlib.sha256(b"1"*(1100*factor)).hexdigest(), echo=h.hexdigest())


def order(i):
    # Balanced Latin square. Every implementation occupies every slot once
    # and follows each of the other implementations exactly once.
    return [ORDER[(i + offset) % 6] for offset in (0, 1, -1, 2, -2, 3)]


def metrics(row,factor=1):
    raw = row["samples"]
    require(len(raw)==1000*factor and all(type(x) is int and x>0 for x in raw))
    require(type(row["peak_KiB"]) is int and row["peak_KiB"]>0)
    ordered=sorted(raw)
    return [ordered[500*factor-1],ordered[950*factor-1],ordered[990*factor-1],factor*1e12/sum(raw),row["peak_KiB"]]


def instability(runs):
    noisy=[]
    for name in ORDER:
        rows=[row["metrics"] for batch in runs for row in batch if row["name"]==name]
        require(len(rows)==6)
        for key,values in zip(("p50","p95","p99","throughput","peak"),zip(*rows,strict=True),strict=True):
            cv=statistics.pstdev(values)/statistics.mean(values)
            if cv>0.10+1e-12:
                noisy.append((name,key,round(100*cv,3)))
    return noisy


def audit(data):
    require(data["reference"] == REFERENCE and data["template"] == TEMPLATE)
    require(set(data["files"])==set(FILES) and len(data["runs"])==6)
    require(all(len(s)==64 and int(s,16)>0 for s in data["files"].values()))
    info=data["preflight"]
    require(info["seconds"]==[3,5] and info["affinity"]==[info["cpu"]])
    require(int(paired.choose(info["before"],info["after"]))==info["cpu"])
    Path("target").mkdir(exist_ok=True)
    fixture()
    noisy=[]
    for group,factor,expected in [("runs",1,EXPECTED),("sustained",5,paired.EXPECTED)]:
        digests=controls(factor)
        require(len(data[group])==6)
        for i,batch in enumerate(data[group]):
            require([r["name"] for r in batch]==order(i))
            for row in batch:
                require(row["digest"]==digests.get(row["name"],expected))
                require(row["metrics"]==metrics(row,factor))
        noisy.extend((group,*issue) for issue in instability(data[group]))
    if noisy:
        print("Inconclusive cross-runtime CV (%)",noisy)
        return ["four_runtimes"]
    return ["four_runtimes","stable_cross"]


def cohort(i):
    # Independent JVMs, alternating compiler treatment and payload order.
    cells=[(name,tier) for name in ("ping","echo") for tier in ("default","c1","batch")]
    return cells if i%2==0 else cells[::-1]


def audit_ffi(data,cpu):
    require(data["cpu"]==cpu and data["template"]==TEMPLATE and len(data["series"])==6)
    digests=controls()
    for i,series in enumerate(data["series"]):
        require([(row["name"],row["tier"]) for row in series]==cohort(i))
        for row in series:
            require(row["digest"]==digests[row["name"]] and metrics(row)==row["metrics"])
    for key in ("scheduling","control"):
        require(len(data[key])==6)
        for i,batch in enumerate(data[key]):
            require([r["name"] for r in batch]==trace_order(i))
            for row in batch:
                require(row["instrumented"] is (key=="scheduling"))
                require([v["warmup"] for v in row["passes"]]==[100,1200])
                for v in row["passes"]:
                    require(v["digest"]==digests[row["name"]] and len(v["samples"])==1000)
                    require(all(len(s)==2 and all(type(x) is int and x>=0 for x in s) and s[0]>0 for s in v["samples"]))
                    if key=="control":
                        require(all(s[1]==0 for s in v["samples"]))
    require(len(data["traces"])==6)
    tail={"ping":[],"echo":[]}
    for i,batch in enumerate(data["traces"]):
        require([r["name"] for r in batch]==trace_order(i))
        for row in batch:
            samples=row["trace"]
            require(row["digest"]==digests[row["name"]] and len(samples)==1000)
            require(all(len(s)==4 and all(type(x) is int and x>=0 for x in s) and s[0]>0 for s in samples))
            tail[row["name"]].extend(sorted(samples,key=lambda s:s[0])[-10:])
    for name,samples in tail.items():
        print("Instrumented slowest 1%",name,"N",len(samples),
              "thread CPU < half wall",sum(2*c<w for w,c,j,g in samples),
              "JIT counter advanced",sum(j>0 for w,c,j,g in samples),
              "GC count advanced",sum(g>0 for w,c,j,g in samples))
    for name,tier in cohort(0):
        rows=[r["metrics"] for series in data["series"] for r in series if (r["name"],r["tier"])==(name,tier)]
        tails=[r[2] for r in rows]
        print("Diagnostic only",name,tier,"median ns",list(map(statistics.median,zip(*rows)))[:3],
              "p99 CV %",round(100*statistics.pstdev(tails)/statistics.mean(tails),3))


def trace_order(i):
    return ["ping","echo"] if i%2==0 else ["echo","ping"]


def ffi_cost(java,cpu):
    data=dict(template=TEMPLATE,cpu=cpu,series=[])
    for i in range(6):
        batch=[]
        data["series"].append(batch)
        for name,tier in cohort(i):
            require(os.sched_getaffinity(0)=={cpu})
            args={"default":[],"c1":["-XX:TieredStopAtLevel=1"],"batch":["-Xbatch"]}[tier]
            row=json.loads(subprocess.check_output([java[0],*args,*java[1:],name],timeout=150))
            row.update(name=name,tier=tier,metrics=metrics(row))
            batch.append(row)
            Path("target/cross/ffi-cost.json").write_text(json.dumps(data,separators=(",",":")))
    data["traces"]=[]
    for i in range(6):
        batch=[]
        data["traces"].append(batch)
        for name in trace_order(i):
            require(os.sched_getaffinity(0)=={cpu})
            args=[java[0],"-Dprobe.trace=true",*java[1:],name]
            row=json.loads(subprocess.check_output(args,timeout=150))
            batch.append(dict(row,name=name))
            Path("target/cross/ffi-cost.json").write_text(json.dumps(data,separators=(",",":")))
    data["scheduling"],data["control"]=[],[]
    for i in range(6):
        for key in (("control","scheduling") if i%2 else ("scheduling","control")):
            mode="true" if key=="scheduling" else "control"
            batch=[]
            data[key].append(batch)
            for name in trace_order(i):
                require(os.sched_getaffinity(0)=={cpu})
                args=[java[0],f"-Dprobe.scheduling={mode}",*java[1:],name]
                row=json.loads(subprocess.check_output(args,timeout=150))
                batch.append(dict(row,name=name))
                Path("target/cross/ffi-cost.json").write_text(json.dumps(data,separators=(",",":")))
    audit_ffi(data,cpu)


def main():
    directory = Path("target/comparison").resolve()
    java = ["java","-Xmx256m","-Djna.library.path="+str(directory),"-cp",
            os.pathsep.join(str(directory/name) for name in FILES if name.endswith(".jar")),"probe.HostKt"]
    commands = {name:[*java,name] for name in ORDER}
    commands.update(rust=[str(directory/"candidate")],icloudpd=[sys.executable,"-B","tests/performance.py","--oracle"])
    Path("target").mkdir(exist_ok=True)
    fixture()
    info=paired.prepare()
    data=dict(template=TEMPLATE, reference=REFERENCE, preflight=info, runs=[],
              files={f:hashlib.sha256((directory/f).read_bytes()).hexdigest() for f in FILES},
              java=subprocess.check_output(["java","--version"],text=True).splitlines()[0],
              python=sys.version.split()[0])
    data["sustained"]=[]
    for group,factor in [("runs",1),("sustained",5)]:
        for i in range(6):
            batch=[]
            data[group].append(batch)
            for key in order(i):
                require(os.sched_getaffinity(0)=={info["cpu"]})
                row=json.loads(subprocess.check_output(commands[key]+(["--paired"] if factor==5 else []),timeout=150))
                row["name"]=key
                row["metrics"]=metrics(row,factor)
                batch.append(row)
                Path("target/cross/runtime.json").write_text(json.dumps(data,separators=(",",":")))
    audit(data)
    ffi_cost(java,info["cpu"])
    jitter.run(Path("target/cross/diagnostics.json"))
    rust_tail.collect(commands["rust"][0],Path("target/cross/rust-trace.json"))
    for name in ORDER:
        rows=[r["metrics"] for batch in data["runs"] for r in batch if r["name"]==name]
        print(name, "median", list(map(statistics.median,zip(*rows))))


if __name__=="__main__":
    main()
