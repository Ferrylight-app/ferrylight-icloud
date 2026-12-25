"""Supplemental stream diagnostics for an already verified preview. Never grants gate credit."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import sys
import tomllib

import gate
import mobile_reports


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def log_digests(start, end):
    """Both message timestamps must be real seconds in the same UTC job step."""
    gate.require(0 <= end - start <= 3600)
    stamps = [datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S ERROR    ") for t in range(start, end+1)]
    single = {msg: {digest(t+msg+"\n") for t in stamps} for msg in ("expired", "unavailable")}
    single["continue"] = {
        digest(t+"unavailable\n"+next_time+"Error processing user alice, continuing with next user...\n")
        for i,t in enumerate(stamps) for next_time in stamps[i:i+2]
    }
    return single


def compatible(row, logs, version):
    a,b = row["reference"],row["candidate"]
    group,key = row["group"],row["case"]
    if group=="mobile_cli" and key in mobile_reports.REPORTS|{mobile_reports.IMAGE}:
        try:
            mobile_reports.validate(row)
        except ValueError:
            return False
        return True
    if any(a[k]!=b[k] for k in ("err","code","effects")):
        return False
    if group=="options" and key=="--version.success":
        return (a["code"]==0 and a["err"]==digest("") and
                a["out"]==digest("version:0.0.1, commit sha:abcdefgh, commit timestamp:Fri Feb 13 23:31:30 2009 UTC\n") and
                b["out"]==digest(f"ferrylight-icloud {version} (compatibility target icloudpd 1.36.2)\n"))
    messages = {"expiry.success":"expired","expiry.error":"expired","retry.success":"continue",
                "retry.error":"unavailable","restart.error":"unavailable"}
    if group=="automation" and key in messages:
        return (a["code"]==(130 if key=="retry.success" else 1) and a["err"]==digest("") and
                all(x["out"] in logs[messages[key]] for x in (a,b)))
    return a==b


def report(root, start, end):
    from outcomes import STAGES, expected, reached
    sha=gate.security.head()
    gate.parity.cases(root,gate.decode,sha)
    logs=log_digests(start,end)
    version=tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
    rows=[gate.decode(line) for line in (root/"comparisons.jsonl").read_bytes().splitlines()]
    for group,keys in gate.parity.required().items():
        subset=[row for row in rows if row["group"]==group]
        gate.require({r["case"] for r in subset}==keys)
        literal=functional=0
        for row in subset:
            key=row["case"]
            code=expected(group,key)
            status=row["reference"]["code"]
            if code is not None and status!=code or key.endswith(".error") and code is None and status==0:
                continue
            if group=="automation" and key in STAGES and not all(reached(key,t) for t in row["events"]):
                continue
            literal+=row["reference"]==row["candidate"]
            functional+=compatible(row,logs,version)
        print(group, "pairs",len(keys),"literal",literal,"functional",functional)


if __name__=="__main__":
    report(Path(sys.argv[1]),int(sys.argv[2]),int(sys.argv[3]))
