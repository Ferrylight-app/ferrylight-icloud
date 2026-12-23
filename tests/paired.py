"""Interleaved release A/A and A/B controls. Status 2 means inconclusive, 1 means regression."""
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
from pathlib import Path
from performance import TEMPLATE, METRICS, fixture

EXPECTED = "61668189457107ce6797424bbc7cbcd6c90eaf33f9f514966643714bffcc6830"

PAIRS = 6
ROUNDS = ("control", "candidate", "repeat")


def measure(executable):
    result = json.loads(subprocess.check_output([executable, "--paired"], timeout=120))
    if result["digest"] != EXPECTED:
        raise ValueError("projection mismatch")
    raw = result["samples"]
    if len(raw) != 5000 or not all(isinstance(x, int) and x > 0 for x in raw):
        raise ValueError("missing timings")
    ordered = sorted(raw)
    computed = [ordered[2499], ordered[4749], ordered[4949], 5e12/sum(raw)]
    if not all(math.isclose(x, y) for x, y in zip(result["metrics"], computed, strict=False)):
        raise ValueError("metric mismatch")
    if len(result["metrics"]) != 5 or not result["metrics"][4] > 0:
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


def run(base, candidate, output):
    cpu = max(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    if os.sched_getaffinity(0) != {cpu}:
        raise RuntimeError("CPU affinity unavailable")
    fixture()
    report = dict(template=TEMPLATE, expected=EXPECTED, arch=platform.machine(),
                  rust=subprocess.check_output(["rustc", "-V"], text=True).strip(),
                  binaries=[hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (base, candidate)],
                  cpu=cpu, warmup=500, samples=5000, rounds={key: [] for key in ROUNDS})
    for i in range(PAIRS):
        for j in range(len(ROUNDS)):
            key = ROUNDS[(i+j) % len(ROUNDS)]
            pair = dict(left=base, right=base if key == "control" else candidate)
            order = list(pair) if i % 2 == 0 else list(reversed(pair))
            row = {side: measure(pair[side]) for side in order}
            row["order"] = order
            report["rounds"][key].append(row)
    report["summary"] = {key: summarize(rows) for key, rows in report["rounds"].items()}
    status, reasons = assess(report["summary"])
    report.update(outcome=["pass", "regression", "inconclusive"][status], reasons=reasons)
    Path(output).write_text(json.dumps(report))
    print(report["outcome"], reasons)
    return status


if __name__ == "__main__":
    sys.exit(run(*sys.argv[1:]))
