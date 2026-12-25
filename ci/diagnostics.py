"""Reconstruct typed version and clock observations without discarding streams."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import tomllib

from observations import UPSTREAM, observation

TIMED={"retry.success","retry.error","restart.error","expiry.success","expiry.error"}


def require(ok):
    if not ok:
        raise ValueError("invalid diagnostic evidence")


def versions():
    raw=Path("tests/upstream_build.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest()=="16408121bdac8ee2b2c3899b097ae62b715e5053ac65a91c5a64504e31b00f0b")
    meta=json.loads(raw)
    require(meta["revision"]==UPSTREAM and meta["name"]=="icloudpd")
    vi=meta["build"]
    stamp=datetime.fromtimestamp(vi["commit_timestamp"],timezone.utc).strftime("%a %b %d %H:%M:%S %Y UTC")
    reference=f'version:{vi["version"]}, commit sha:{vi["commit_sha"]}, commit timestamp:{stamp}\n'
    manifest=tomllib.loads(Path("Cargo.toml").read_text())["package"]
    packages=tomllib.loads(Path("Cargo.lock").read_text())["package"]
    package,=[row for row in packages if "source" not in row]
    require(package["name"]=="ferrylight-icloud" and all(package[k]==manifest[k] for k in ("name","version")))
    candidate=f'{package["name"]} {package["version"]} (compatibility target {meta["name"]} {meta["release"]})\n'
    return [observation((0,value,"",[])) for value in (reference,candidate)]


def line(epoch, text):
    return datetime.fromtimestamp(epoch,timezone.utc).strftime("%Y-%m-%d %H:%M:%S ERROR    ")+text+"\n"


def failed(key, first, last):
    if key.startswith("expiry"):
        return line(first,"expired")
    log=line(first,"unavailable")
    if key=="retry.success":
        log+=line(last,"Error processing user alice, continuing with next user...")
    return log


def check_probe(probes):
    require(type(probes) is list and len(probes)==2)
    for (period,epoch),pair in zip(((1,1700000000),(3,1735689599)),probes):
        require(type(pair) is list and len(pair)==2)
        for i,row in enumerate(pair):
            expected=dict(starts=[0,period,period*2],elapsed=2*period,
                          waits=[1]*(2*period) if i==0 else [period]*2,
                          streams=observation((130,failed("retry.success",epoch,epoch),"",[])))
            require(json.dumps(row,sort_keys=True)==json.dumps(expected,sort_keys=True))


def timed(row,proof):
    key=row["case"]
    watch=key=="retry.success"
    require(key in TIMED and type(proof) is dict)
    require(set(proof)==({"windows","ticks","delays","probes"} if watch else {"windows"}))
    windows=proof["windows"]
    require(type(windows) is list and len(windows)==2)
    if watch:
        check_probe(proof["probes"])
        require(json.dumps(proof["ticks"])=="[1, 1, 1]")
        delays=proof["delays"]
        require(type(delays) is list and len(delays)==2 and
                all(type(ns) is int and 1_000_000_000<=ns<15_000_000_000 for ns in delays))
    effects=({"notified":key.endswith(".success")} if key.startswith("expiry") else
             {"attempts":3 if watch else 1,"files":[]})
    for side,window in zip(("reference","candidate"),windows):
        require(type(window) is list and len(window)==2 and all(type(x) is int for x in window))
        start,end=window
        require(0<start<=end<=start+60 and end<4102444800)
        if watch and side=="candidate":
            require(sum(delays)<(end-start+1)*1_000_000_000)
        require(any(row[side]==observation((130 if watch else 1,failed(key,t,last),"",effects))
                    for t in range(start,end+1) for last in range(t,min(end,t+int(watch))+1)))
