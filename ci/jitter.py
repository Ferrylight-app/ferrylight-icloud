"""Diagnostic cohort only. Never substitute these samples for uninstrumented timings."""
import json
from pathlib import Path
import statistics
import subprocess
import sys
import os

sys.path.insert(0, str(Path("tests").resolve()))
from performance import EXPECTED, REFERENCE, TEMPLATE, fixture


def require(ok):
    if not ok:
        raise ValueError("invalid diagnostic cohort")


def order(i):
    return ["normal", "manual"] if i%2==0 else ["manual", "normal"]


def audit(data, cpu):
    require(data["reference"]==REFERENCE and data["template"]==TEMPLATE and data["cpu"]==cpu)
    require(len(data["pairs"])==6)
    for i, pair in enumerate(data["pairs"]):
        require([r["mode"] for r in pair]==order(i))
        for row in pair:
            require(row["digest"]==EXPECTED and len(row["samples"])==len(row["traces"])==1000)
            require(type(row["peak_KiB"]) is int and row["peak_KiB"]>0)
            for duration, trace in zip(row["samples"],row["traces"]):
                require(type(duration) is int and duration>0 and len(trace)==4)
                require(all(type(x) is int and x>=0 for x in trace) and 0<trace[0] and trace[1]<=duration)
                require(row["mode"]!="manual" or trace[1]==0)


def summary(data):
    for mode in order(0):
        rows=[r for pair in data["pairs"] for r in pair if r["mode"]==mode]
        p99=[sorted(r["samples"])[989] for r in rows]
        slow=[(d,t) for row in rows for d,t in sorted(zip(row["samples"],row["traces"]))[-10:]]
        cpu=[sorted(t[0] for t in r["traces"])[989] for r in rows]
        print(mode,"thread CPU p99 ns",cpu,"CV %",round(100*statistics.pstdev(cpu)/statistics.mean(cpu),2))
        print(mode, "p99 ns", p99, "CV %", round(100*statistics.pstdev(p99)/statistics.mean(p99),2),
              "slowest 60 with GC/switch/fault/off CPU>10%", sum(t[1]>0 for d,t in slow),
              sum(t[2]>0 for d,t in slow), sum(t[3]>0 for d,t in slow), sum(t[0]<d*.9 for d,t in slow))


def run(path):
    cpu,=os.sched_getaffinity(0)
    data=dict(template=TEMPLATE, reference=REFERENCE, cpu=cpu, pairs=[])
    for i in range(6):
        pair=[]
        data["pairs"].append(pair)
        for mode in order(i):
            require(os.sched_getaffinity(0)=={cpu})
            row=json.loads(subprocess.check_output([sys.executable,"-B","tests/performance.py","--diagnose",mode],timeout=150))
            pair.append(row)
            path.write_text(json.dumps(data,separators=(",",":")))
    audit(data,cpu)
    summary(data)


if __name__=="__main__":
    fixture()
    run(Path(sys.argv[1]))
