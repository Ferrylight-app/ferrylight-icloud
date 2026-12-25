"""Instrumented cohort separate from the release timing samples."""
import json
import statistics
import subprocess
from performance import EXPECTED
from paired import EXPECTED as PAIRED

def audit(rows, *, paired=False):
    size,expected=(5000,PAIRED) if paired else (1000,EXPECTED)
    if not isinstance(rows,list) or len(rows)!=6:
        raise ValueError("missing Rust traces")
    for row in rows:
        if row["digest"]!=expected or len(row["samples"])!=size or len(row["trace"])!=size:
            raise ValueError("wrong Rust workload")
        for ns,counts in zip(row["samples"],row["trace"],strict=True):
            if (not isinstance(counts,list) or len(counts)!=4 or type(ns)!=int or ns<=0
                    or any(type(x)!=int or x<0 for x in counts) or counts[0]==0):
                raise ValueError("invalid CPU counters")

def summary(rows, *, paired=False):
    audit(rows,paired=paired)
    count=len(rows[0]["samples"])//100
    rank=99*count-1
    def cv(a):
        return round(100*statistics.pstdev(a)/statistics.mean(a),2)
    raw=[list(zip(row["samples"],row["trace"])) for row in rows]
    slow=[sample for run in raw for sample in sorted(run,key=lambda sample:sample[0])[-count:]]
    return dict(minor_per_process=[sum(t[2] for n,t in run) for run in raw],
                major_per_process=[sum(t[3] for n,t in run) for run in raw],
                slow_count=len(slow),p99_cv=cv([sorted(n for n,t in run)[rank] for run in raw]),
                cpu99_cv=cv([sorted(t[0] for n,t in run)[rank] for run in raw]),
                slow_off_cpu=sum(t[0]<n*0.90 for n,t in slow),
                slow_switch=sum(t[1]>0 for n,t in slow),
                slow_fault=sum(t[2]+t[3]>0 for n,t in slow))

def collect(executable,path, *, paired=False):
    rows=[]
    for _ in range(6):
        rows.append(json.loads(subprocess.check_output([executable,"--paired-trace" if paired else "--trace"],timeout=120)))
        path.write_text(json.dumps(rows,separators=(",",":")))
    print("Rust diagnostic cohort",summary(rows,paired=paired))
