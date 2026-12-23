"""Instrumented cohort separate from the release timing samples."""
import json
import statistics
import subprocess
from performance import EXPECTED

def audit(rows):
    if not isinstance(rows,list) or len(rows)!=6:
        raise ValueError("missing Rust traces")
    for row in rows:
        if row["digest"]!=EXPECTED or len(row["samples"])!=1000 or len(row["trace"])!=1000:
            raise ValueError("wrong Rust workload")
        for ns,counts in zip(row["samples"],row["trace"],strict=True):
            if (not isinstance(counts,list) or len(counts)!=4 or type(ns)!=int or ns<=0
                    or any(type(x)!=int or x<0 for x in counts) or counts[0]==0):
                raise ValueError("invalid CPU counters")

def summary(rows):
    audit(rows)
    def cv(a):
        return round(100*statistics.pstdev(a)/statistics.mean(a),2)
    raw=[list(zip(row["samples"],row["trace"])) for row in rows]
    slow=[sample for run in raw for sample in sorted(run)[-10:]]
    return dict(p99_cv=cv([sorted(n for n,t in run)[989] for run in raw]),
                cpu99_cv=cv([sorted(t[0] for n,t in run)[989] for run in raw]),
                slow_off_cpu=sum(t[0]<n*0.90 for n,t in slow),
                slow_switch=sum(t[1]>0 for n,t in slow),
                slow_fault=sum(t[2]+t[3]>0 for n,t in slow))

def collect(executable,path):
    rows=[]
    for _ in range(6):
        rows.append(json.loads(subprocess.check_output([executable,"--trace"],timeout=120)))
        path.write_text(json.dumps(rows,separators=(",",":")))
    print("Rust diagnostic cohort",summary(rows))
