"""One offline paired + cross run on an operator-reserved Linux core. Never seals CI."""
import argparse
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
import zipfile

import compare
import offline_timing
from paired import audit_series, audit as paired_audit

BASE = "781d0d9e6de5c9c14fc67b740839247524f35e2a"
ROOT = Path("/sys/devices/system/cpu")
RESULTS = ("paired.json", "control-trace.json", "revisions.txt", "cross/runtime.json",
           "cross/rust-trace.json", "cross/diagnostics.json", "cross/ffi-cost.json")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL).strip()


def cores(text):
    result = set()
    for block in text.strip().split(","):
        if block:
            subset = list(map(int, block.split("-")))
            require(len(subset) <= 2 and 0 <= subset[0] <= subset[-1] < 65536, "bad topology")
            result.update(range(subset[0], subset[-1]+1))
    return result


def topology(cpu, observer):
    online = cores((ROOT/"online").read_text())
    siblings = cores((ROOT/f"cpu{cpu}/topology/thread_siblings_list").read_text()) & online
    require(cpu in siblings and observer in online - siblings, "observer shares core or offline CPU")
    require(siblings <= cores((ROOT/"isolated").read_text()), "CPU or online sibling not isolated")
    return sorted(siblings)


def plan_file(path, digest):
    data = path.read_bytes()
    require(sha(data) == digest, "plan digest mismatch")
    p = json.loads(data)
    require(set(p) == {"revision","run","attempt","timers","bindings","cpu","observer","khz","max_mC"},
            "unexpected plan fields")
    for k in ("cpu","observer","khz","max_mC","run","attempt"):
        require(type(p[k]) is int and p[k] >= (0 if k in ("cpu","observer") else 1), "invalid plan")
    require(p["cpu"] != p["observer"] and p["max_mC"] <= 100000, "invalid CPU or thermal ceiling")
    require(command("git","rev-parse","HEAD") == p["revision"] and not command("git","status","--porcelain"),
            "wrong revision or dirty checkout")
    return p


def staged(p, directory):
    files = {}
    for key, names in (("timers", {"base","candidate","compiler","revisions.txt"}),
                       ("bindings", (set(compare.FILES)-{"candidate"}) | {"REVISION"})):
        archive = directory/(key+".zip")
        require(archive.stat().st_size <= 64*1024*1024 and sha(archive.read_bytes()) == p[key], "archive digest")
        with zipfile.ZipFile(archive) as z:
            require(sorted(z.namelist()) == sorted(names | {"SHA256SUMS"}) and
                    sum(i.file_size for i in z.infolist()) < 128*1024*1024, "archive inventory")
            manifest = z.read("SHA256SUMS")
            entries = {name:z.read(name) for name in names}
            require(sorted(manifest.decode().splitlines()) ==
                    sorted(sha(data)+"  "+name for name,data in entries.items()), "artifact manifest")
            files[key] = dict(entries, SHA256SUMS=manifest)
    require(files["bindings"]["REVISION"].decode() == p["revision"]+"\n", "binding revision")
    require(files["timers"]["revisions.txt"].decode().splitlines() ==
            [BASE,p["revision"],sha(Path("examples/measure.rs").read_bytes())+"  examples/measure.rs"],
            "timer revision or driver")
    return files


def preflight(p, ref):
    failures = []
    def test(name, fn):
        try:
            if not fn():
                failures.append(name)
        except Exception:
            failures.append(name)
    test("Linux x86_64", lambda: platform.system()=="Linux" and platform.machine()=="x86_64")
    test("Python 3.12.3", lambda: platform.python_version()=="3.12.3")
    test("JDK 17.0.21.1", lambda: command("java","--version").split()[1]=="17.0.21.1")
    test("pinned reference", lambda: command("git","-C",ref,"rev-parse","HEAD")==compare.REFERENCE
         and not command("git","-C",ref,"status","--porcelain"))
    test("locked packages", lambda: all(version(n)==v for n,v in
         (line.split("==") for line in Path("tests/reference.lock").read_text().splitlines())))
    test("core reservation", lambda: topology(p["cpu"],p["observer"]))
    test("affinity", lambda: {p["observer"],p["cpu"]} <= os.sched_getaffinity(0))
    test("thermal telemetry", lambda: temperatures() and max(temperatures()) < p["max_mC"])
    test("fixed frequency", lambda: frequency(p["cpu"]) == [p["khz"]]*3)
    test("IRQ accounting", lambda: interrupts(p["cpu"]) >= 0)
    test("host throttling counters", lambda: throttling() >= 0)
    test("offline interfaces", lambda: all(x.name=="lo" or (x/"operstate").read_text().strip()=="down"
                                         for x in Path("/sys/class/net").iterdir()))
    require(not failures, "environment unavailable: "+", ".join(failures))


def temperatures():
    return [int(s.read_text()) for s in sorted(Path("/sys/class/thermal").glob("thermal_zone*/temp"))]


def frequency(cpu):
    return [int((ROOT/f"cpu{cpu}/cpufreq/scaling_{field}_freq").read_text()) for field in ("min","max","cur")]


def interrupts(cpu):
    header,*body = Path("/proc/interrupts").read_text().splitlines()
    col = header.split().index("CPU"+str(cpu))
    values = [int(line.split()[col+1]) for line in body if re.match(r"^\s*\d+:",line)]
    require(values, "no external IRQ telemetry")
    return sum(values)


def throttling():
    return int(dict(line.split() for line in Path("/sys/fs/cgroup/cpu.stat").read_text().splitlines())["throttled_usec"])


def snapshot(p, siblings, stage):
    ticks = {int(row[0][3:]):list(map(int,row[1:9])) for row in
             (line.split() for line in Path("/proc/stat").read_text().splitlines())
             if row[0].startswith("cpu") and row[0][3:].isdigit()}
    require(os.sched_getaffinity(0)=={p["observer"]}, "observer affinity changed")
    return dict(stage=stage,t=time.monotonic_ns(),khz=frequency(p["cpu"]),temp=temperatures(),
                limited=throttling(),cores={str(i):[interrupts(i),ticks[i]] for i in siblings})


def inspect_samples(samples, p, siblings):
    require(set(siblings) >= {p["cpu"]} and p["observer"] not in siblings, "bad observer")
    stages=[s["stage"] for s in samples]
    require(stages==["paired"]*stages.count("paired")+["cross"]*stages.count("cross"), "stage order")
    for stage in ("paired","cross"):
        require(sum(s["stage"]==stage for s in samples)>=2, "short telemetry")
    for s in samples:
        require(type(s["t"]) is int and s["t"]>0 and type(s["limited"]) is int and s["limited"]>=0,"clock")
        for irq,ticks in s["cores"].values():
            require(len(ticks)==8 and all(type(k) is int and k>=0 for k in [irq,*ticks]),"CPU counters")
        require(s["khz"] == [p["khz"]]*3 and s["temp"] and 0<max(s["temp"])<p["max_mC"],"frequency or temperature")
        require(set(s["cores"])=={str(i) for i in siblings}, "topology change")
    for stage in ("paired","cross"):
        section=[s["cores"][str(p["cpu"])][1] for s in samples if s["stage"]==stage]
        require(section[-1][0]>section[0][0],"no CPU work")
    for a,b in zip(samples,samples[1:]):
        require(0 < b["t"]-a["t"] <= 5_000_000_000 and a["limited"]==b["limited"],"telemetry gap or throttling")
        for i in siblings:
            irq,x = a["cores"][str(i)]
            irq2,y = b["cores"][str(i)]
            require(all(y[k]>=x[k] for k in (0,1,2,3,5,6)), "backwards counters")
            require(irq==irq2 and len(x)==len(y)==8 and x[7]==y[7], "external IRQ or steal")
            if i!=p["cpu"]:
                require(all(x[k]==y[k] for k in (0,1,2,5,6)), "SMT sibling busy")


def run(p, ref, files, out):
    out.mkdir(mode=0o700)
    for key,folder in (("timers","timers"),("bindings","comparison")):
        path=out/folder
        path.mkdir()
        for name,data in files[key].items():
            (path/name).write_bytes(data)
    (out/"comparison/candidate").write_bytes(files["timers"]["candidate"])
    (out/"comparison/candidate").chmod(0o700)
    (out/"cross").mkdir()
    siblings = topology(p["cpu"],p["observer"])
    os.sched_setaffinity(0,{p["observer"]})
    codes = {}
    with (out/"monitor.jsonl").open("x") as log:
        for stage,cmd in (("paired",["bash","ci/paired.sh","measure"]),
                          ("cross",[sys.executable,"-B","ci/offline_timing.py","ci/compare.py"])):
            env=dict(PATH=str(Path(sys.executable).parent)+os.pathsep+os.environ["PATH"],
                     PYTHONPATH=str(ref/"src"),LANG="C.UTF-8",HOME=str(out.resolve()),TZ="UTC")
            with (out/(stage+".log")).open("xb") as stream:
                proc=subprocess.Popen(["taskset","-c",str(p["cpu"]),*cmd],env=env,stdout=stream,
                                      stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,start_new_session=True)
                try:
                    while True:
                        print(json.dumps(snapshot(p,siblings,stage)),file=log,flush=True)
                        if proc.poll() is not None:
                            break
                        time.sleep(1)
                    codes[stage]=proc.returncode
                finally:
                    if proc.poll() is None:
                        import signal
                        os.killpg(proc.pid,signal.SIGKILL)
                        proc.wait()
    checks={k:sha((out/k).read_bytes()) for k in (*RESULTS,"monitor.jsonl","paired.log","cross.log")}
    (out/"receipt.json").write_text(json.dumps(dict(plan=p,siblings=siblings,status=codes,files=checks),sort_keys=True))


def verify(p, files, out):
    receipt=json.loads((out/"receipt.json").read_bytes())
    require(receipt["plan"]==p and set(receipt["files"])==set(RESULTS)|{"monitor.jsonl","paired.log","cross.log"},"receipt")
    require(all(sha((out/k).read_bytes())==v for k,v in receipt["files"].items()),"modified results")
    require((out/"revisions.txt").read_bytes()==files["timers"]["revisions.txt"],"revision")
    d=json.loads((out/"paired.json").read_bytes())
    data=json.loads((out/"cross/runtime.json").read_bytes())
    cpu=p["cpu"]
    require(data["files"]=={k:sha(files["timers" if k=="candidate" else "bindings"][k]) for k in compare.FILES},
            "wrong comparison binaries")
    require(data["python"]=="3.12.3" and data["java"].split()[1]=="17.0.21.1","runtime version")
    require(len(d["series"])==3 and all(s["binaries"]==[sha(files["timers"][k]) for k in ("base","candidate")]
              and s["rust"]==files["timers"]["compiler"].decode().strip() for s in d["series"]),"wrong timer binaries")
    for row in (d,data):
        require(row["preflight"]["cpu"]==cpu and row["preflight"]["machine"]["allowed"]==[cpu],"affinity")
    statuses=[audit_series(s,i) for i,s in enumerate(d["series"])]
    require(statuses==d["statuses"] and receipt["status"]==dict(paired=max(statuses),cross=0),"statuses")
    stable="stable_cross" in compare.audit(data)
    for group in ("runs","sustained"):
        import statistics
        for name in compare.ORDER:
            rows=[r["metrics"] for batch in data[group] for r in batch if r["name"]==name]
            print(group,name,"CV % (p50 p95 p99 throughput peak)",
                  *[round(100*statistics.pstdev(x)/statistics.mean(x),4) for x in zip(*rows,strict=True)])
    compare.audit_ffi(json.loads((out/"cross/ffi-cost.json").read_bytes()),cpu)
    gc=json.loads((out/"cross/diagnostics.json").read_bytes())
    compare.jitter.audit(gc,cpu)
    compare.jitter.summary(gc)
    for f in ("control-trace.json","cross/rust-trace.json"):
        print(compare.rust_tail.summary(json.loads((out/f).read_bytes()),paired=f=="control-trace.json"))
    print("Paired statuses",statuses,"stable_cross",stable)
    inspect_samples([json.loads(s) for s in (out/"monitor.jsonl").read_text().splitlines()],p,receipt["siblings"])
    paired_audit(d)
    require(stable,"unstable comparison")
    print("Offline evidence only. Independent review and CI still required.")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=["check","run","verify"])
    parser.add_argument("plan",type=Path)
    parser.add_argument("digest")
    parser.add_argument("reference",type=Path)
    parser.add_argument("--results",type=Path,default=Path("target"))
    args=parser.parse_args()
    offline_timing.restrict()
    try:
        p=plan_file(args.plan,args.digest)
        files=staged(p,args.plan.parent)
        if args.action!="verify":
            preflight(p,args.reference.resolve())
            print("Preflight passed")
        if args.action=="run":
            require(args.results==Path("target"),"run requires fresh target")
            run(p,args.reference.resolve(),files,args.results)
        if args.action!="check":
            verify(p,files,args.results)
    except (ValueError, KeyError, TypeError, OSError, IndexError, subprocess.SubprocessError) as e:
        sys.exit(str(e) if type(e) is ValueError and str(e).startswith("environment unavailable:") else "Blocked: "+type(e).__name__)
