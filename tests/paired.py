"""Interleaved release A/A and A/B controls. Status 2 means inconclusive, 1 means regression."""
import hashlib
import json
import math
import os
import platform
import re
import statistics
import resource
import time
import subprocess
import sys
from pathlib import Path
from performance import TEMPLATE, METRICS, fixture

EXPECTED = "61668189457107ce6797424bbc7cbcd6c90eaf33f9f514966643714bffcc6830"

PAIRS = 6
ROUNDS = ("control", "candidate", "repeat")


def measure(executable):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic_ns()
    raw = subprocess.check_output([executable, "--paired"], timeout=120)
    elapsed = time.monotonic_ns() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    # Keep parent-side JSON decoding outside the process timing window.
    result = json.loads(raw)
    result["elapsed_ns"] = elapsed
    result["cpu_ns"] = int(1e9*(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime))
    result["preemptions"]=after.ru_nivcsw-before.ru_nivcsw
    result["minor_faults"]=after.ru_minflt-before.ru_minflt
    result["major_faults"]=after.ru_majflt-before.ru_majflt
    return validate(result)


def validate(result):
    if result["digest"] != EXPECTED:
        raise ValueError("projection mismatch")
    raw = result["samples"]
    if len(raw) != 5000 or not all(type(x) is int and x > 0 for x in raw):
        raise ValueError("missing timings")
    ordered = sorted(raw)
    computed = [ordered[2499], ordered[4749], ordered[4949], 5e12/sum(raw)]
    if not all(math.isclose(x, y) for x, y in zip(result["metrics"], computed, strict=False)):
        raise ValueError("metric mismatch")
    if len(result["metrics"]) != 5 or type(result["metrics"][4]) is not int or result["metrics"][4] <= 0 or result["metrics"][4] != result["peak_KiB"]:
        raise ValueError("missing peak memory")
    return result


def summarize(rows):
    if len(rows) != PAIRS:
        raise ValueError("unpaired processes")
    result = {}
    for i, metric in enumerate(METRICS):
        a = [r["left"]["metrics"][i] for r in rows]
        b = [r["right"]["metrics"][i] for r in rows]
        if not all(math.isfinite(x) and x > 0 for x in a + b):
            raise ValueError("invalid measurement")
        ratios = [y/x-1 for x, y in zip(a, b)]
        delta = statistics.median(ratios)
        result[metric] = dict(left=statistics.median(a), right=statistics.median(b),
                              delta=delta, mad=statistics.median(abs(x-delta) for x in ratios),
                              spread=max(statistics.pstdev(group)/statistics.mean(group) for group in (a, b)))
    return result


def assess(summary):
    reasons = []
    regressions = []
    for metric in METRICS:
        control = summary["control"][metric]
        if max(abs(control["delta"]), control["mad"], control["spread"]) > 0.1 + 1e-12:
            reasons.append("noisy A/A " + metric)
        changes = [summary[key][metric] for key in ROUNDS[1:]]
        if any(max(v["mad"], v["spread"]) > 0.1 + 1e-12 for v in changes):
            reasons.append("noisy A/B " + metric)
        losses = [v["delta"] * (-1 if metric == "pages_per_second" else 1) > 0.1 + 1e-12 for v in changes]
        if all(losses):
            regressions.append(metric)
        elif any(losses):
            reasons.append("inconsistent " + metric)
    if reasons:
        return 2, reasons
    return (1, regressions) if regressions else (0, [])


def audit_series(report, index):
    if (report["template"] != TEMPLATE or report["expected"] != EXPECTED
            or report["samples"] != 5000 or report["warmup"] != 500
            or report["arch"] != "x86_64" or not report["rust"].startswith("rustc 1.91.1 ")
            or type(report["cpu"]) is not int or report["cpu"] < 0
            or len(report["binaries"]) != 2 or any(not re.fullmatch("[a-f0-9]{64}", v) for v in report["binaries"])
            or set(report["rounds"]) != set(ROUNDS)):
        raise ValueError("unexpected benchmark protocol")
    summary = {}
    for key in ROUNDS:
        rows = report["rounds"][key]
        for i, row in enumerate(rows):
            if row["order"] != (["right", "left"] if (i+index) % 2 else ["left", "right"]):
                raise ValueError("missing alternation")
            for side in ("left", "right"):
                validate(row[side])
                if any(type(row[side][k]) is not int or row[side][k] <= 0 for k in ("elapsed_ns", "cpu_ns")):
                    raise ValueError("missing process counters")
                for counter in ("preemptions","minor_faults","major_faults"):
                    if type(row[side][counter]) is not int or row[side][counter]<0:
                        raise ValueError("invalid process counters")
        summary[key] = summarize(rows)
    status, reasons = assess(summary)
    if summary != report["summary"] or report["outcome"] != ["pass", "regression", "inconclusive"][status] or report["reasons"] != reasons:
        raise ValueError("unverified performance budget")


    return status


def audit(bundle):
    series = bundle["series"]
    if len(series) != 3 or len({(tuple(r["binaries"]),r["cpu"],r["rust"]) for r in series}) != 1:
        raise ValueError("wrong repetition count or changed environment")
    if not isinstance(bundle.get("preflight"),dict):
        raise ValueError("missing CPU preflight")
    preflight = bundle["preflight"]
    if int(choose(preflight["before"],preflight["after"]))!=series[0]["cpu"] or preflight["cpu"]!=series[0]["cpu"]:
        raise ValueError("unexpected affinity")
    machine=preflight.get("machine",{})
    if not all(machine.get(k) for k in ("model","kernel","quota","siblings","allowed")):
        raise ValueError("missing runner metadata")
    if (machine["allowed"] != sorted(map(int,preflight["before"])) or
            preflight.get("seconds") != [3,5] or preflight.get("affinity") != [series[0]["cpu"]]):
        raise ValueError("invalid warmup or affinity")
    statuses = [audit_series(report, index) for index, report in enumerate(series)]
    if statuses != [0]*3 or bundle["statuses"] != statuses:
        raise ValueError("blocked series")


def counters():
    result = {}
    for line in Path("/proc/stat").read_text().splitlines():
        key, *fields = line.split()
        if key.startswith("cpu") and key[3:].isdigit():
            # guest time is already counted in user time.
            result[int(key[3:])] = list(map(int, fields[:8]))
    return result


def choose(before, after):
    def score(cpu):
        delta = [y-x for x,y in zip(before[cpu], after[cpu], strict=True)]
        total = sum(delta)
        if len(delta)!=8 or total<=0 or delta[3]<0 or delta[3]>total:
            raise ValueError("invalid CPU counters")
        # Prefer the highest index on ties to avoid the boot CPU.
        return (delta[3]/total, int(cpu))
    if not before or before.keys()!=after.keys():
        raise ValueError("CPU set changed")
    return max(before, key=score)


def prepare():
    # Keep compiler teardown and CPU frequency ramp outside the first pair.
    allowed = sorted(os.sched_getaffinity(0))
    def sample():
        snapshot = counters()
        return {cpu:snapshot[cpu] for cpu in allowed}
    before = sample()
    time.sleep(3)
    after = sample()
    cpu = choose(before, after)
    os.sched_setaffinity(0, {cpu})
    until = time.monotonic()+5
    block = bytes(65536)
    while time.monotonic()<until:
        hashlib.sha256(block).digest()
    def read(path):
        try:
            return Path(path).read_text().strip() or "unavailable"
        except OSError:
            return "unavailable"
    model=next((line.split(":",1)[1].strip() for line in read("/proc/cpuinfo").splitlines()
                if line.startswith("model name") and ":" in line),"unavailable")
    machine=dict(model=model,kernel=platform.release(),allowed=allowed,
                 quota=read("/sys/fs/cgroup/cpu.max"),
                 siblings=read(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"),
                 governor=read(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor"))
    return dict(cpu=cpu, before=before, after=after,machine=machine,seconds=[3,5],
                affinity=sorted(os.sched_getaffinity(0)))


def control_tail(rows):
    # Diagnostic only. Show temporal clustering without changing any samples
    # or scoring. Split each baseline process into ten fixed 500-page bins.
    for i, row in enumerate(rows):
        for side in row["order"]:
            run = row[side]
            limit = run["metrics"][2]
            raw = run["samples"]
            yield dict(pair=i, side=side, p99=limit, preemptions=run["preemptions"],
                       minor=run["minor_faults"], major=run["major_faults"],
                       above=[sum(t>limit for t in raw[j:j+500]) for j in range(0,len(raw),500)])


def run(base, candidate, index):
    cpu = max(os.sched_getaffinity(0))
    if os.sched_getaffinity(0) != {cpu}:
        raise RuntimeError("CPU affinity unavailable")
    fixture()
    report = dict(template=TEMPLATE, expected=EXPECTED, arch=platform.machine(),
                  rust=Path(base).with_name("compiler").read_text().strip(),
                  binaries=[hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (base, candidate)],
                  cpu=cpu, warmup=500, samples=5000, rounds={key: [] for key in ROUNDS})
    for i in range(PAIRS):
        for j in range(len(ROUNDS)):
            key = ROUNDS[(i+j) % len(ROUNDS)]
            pair = dict(left=base, right=base if key == "control" else candidate)
            order = list(pair) if (i+index) % 2 == 0 else list(reversed(pair))
            row = {side: measure(pair[side]) for side in order}
            row["order"] = order
            report["rounds"][key].append(row)
    report["summary"] = {key: summarize(rows) for key, rows in report["rounds"].items()}
    status, reasons = assess(report["summary"])
    report.update(outcome=["pass", "regression", "inconclusive"][status], reasons=reasons)

    print(report["outcome"], reasons)
    return status, report


def suite(base, candidate, output):
    bundle = dict(series=[], statuses=[], preflight=prepare())
    for index in range(3):
        status, report = run(base, candidate, index)
        bundle["series"].append(report)
        bundle["statuses"].append(status)
        Path(output).write_text(json.dumps(bundle))
    # Do not instrument or alter any primary timing. Probe the same baseline
    # after all rounds on the same core, including after a noisy measurement.
    import rust_tail
    for index,report in enumerate(bundle["series"]):
        print("A/A p99 blocks",index+1,list(control_tail(report["rounds"]["control"])))
    rust_tail.collect(base,Path(output).with_name("control-trace.json"),paired=True)
    return max(bundle["statuses"])


if __name__ == "__main__":
    sys.exit(suite(*sys.argv[1:]))
