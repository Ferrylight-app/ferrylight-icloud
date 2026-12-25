"""Five alternating release-process pairs. Run in a clean checkout on Linux."""
import gc
import hashlib
import json
import math
import platform
import resource
import statistics
import subprocess
import sys
import time
from pathlib import Path

EXPECTED = "15522786e2958d97ec2574054eae8bafd088f5e6ea135a1285ccdee02b0b857e"
TEMPLATE = "17fdfa610139fb83e64ca15264e4fa70bda3d95609474ed0c86496132eff2610"
REFERENCE = "7c6eb78437be996e15adb8716e23d187387dc518"
METRICS = ("p50_ns", "p95_ns", "p99_ns", "pages_per_second", "peak_KiB")


def fixture():
    masters, assets = [], []
    for i in range(128):
        fields = {"resOriginalVidComplFileType": {"value": "movie"}} if i % 2 else {}
        fields["itemType"] = {"value": "public.jpeg"}
        if i % 2:
            fields["resOriginalVidComplRes"] = {"value": dict(size=32, downloadURL="https://example.invalid", fileChecksum="x")}
        masters.append(dict(recordName=f"m-{i}", recordType="CPLMaster", fields=fields))
        assets.append(dict(recordName=f"a-{i}", recordType="CPLAsset", fields={"masterRef": {"value": {"recordName": f"m-{i}"}}}))
    data = json.dumps(dict(zone="z0000", status=200, records=masters + assets), separators=(",", ":"))
    if hashlib.sha256(data.encode()).hexdigest() != TEMPLATE:
        sys.exit("fixture mismatch")
    Path("target/big.json").write_text(data)


def oracle(diagnostic=None, factor=1):
    from pyicloud_ipd.services import photos
    root = Path(photos.__file__).resolve().parents[3]
    if subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip() != REFERENCE:
        sys.exit("wrong reference")
    page = Path("target/big.json").read_text()
    samples = []
    digest = hashlib.sha256()
    traces = []
    pauses = []
    if diagnostic:
        def collect(phase, info):
            pauses.append((phase, time.perf_counter_ns(), info["generation"]))
        gc.callbacks.append(collect)
        if diagnostic == "manual":
            gc.disable()
    for i in range(1100*factor):
        data = page.replace("z0000", f"z{i:04}")
        if diagnostic:
            pauses.clear()
            before = resource.getrusage(resource.RUSAGE_SELF)
            cpu = time.process_time_ns()
        start = time.perf_counter_ns()
        v = json.loads(data)
        masters = {r["recordName"]: r for r in v["records"] if r["recordType"] == "CPLMaster"}
        items = []
        for r in v["records"]:
            if r["recordType"] == "CPLAsset":
                asset = photos.PhotoAsset(masters[r["fields"]["masterRef"]["value"]["recordName"]], r)
                items.append(dict(id=r["recordName"], live=photos.LivePhotoVersionSize.ORIGINAL in asset.versions, zone=v["zone"]))
        output = json.dumps(dict(items=items, next="r:128"), separators=(",", ":"))
        elapsed = time.perf_counter_ns() - start
        if diagnostic:
            used = time.process_time_ns()-cpu
            after = resource.getrusage(resource.RUSAGE_SELF)
            events = list(pauses)
            gc_ns = sum(max(0, min(stop, start+elapsed)-max(begin, start))
                        for (_, begin, _), (_, stop, _) in zip(events[::2], events[1::2]))
            if i>=100:
                traces.append([used, gc_ns, after.ru_nivcsw-before.ru_nivcsw, after.ru_minflt-before.ru_minflt])
        digest.update(output.encode())
        if i >= 100*factor:
            samples.append(elapsed)
    if diagnostic:
        gc.callbacks.remove(collect)
        gc.enable()
        print(json.dumps(dict(mode=diagnostic, traces=traces, samples=samples, digest=digest.hexdigest(),
                              peak_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)))
        return
    raw = samples.copy()
    samples.sort()
    print(json.dumps(dict(digest=digest.hexdigest(), samples=raw, peak_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, metrics=[samples[500*factor-1], samples[950*factor-1], samples[990*factor-1],
                                                             factor*1e12/sum(samples), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss])))


def batch():
    fixture()
    jobs = {"rust": ["target/release/examples/measure"], "icloudpd": [sys.executable, __file__, "--oracle"]}
    rows = {k: [] for k in jobs}
    digests = set()
    for i in range(5):
        for key in reversed(jobs) if i % 2 else jobs:
            report = json.loads(subprocess.check_output(jobs[key], timeout=120))
            digests.add(report["digest"])
            rows[key].append(report["metrics"])
    if digests != {EXPECTED}:
        sys.exit("projection mismatch")
    result = dict(template=TEMPLATE, reference=REFERENCE, digest=digests.pop(), arch=platform.machine(),
                  python=platform.python_version(), rust=subprocess.check_output(["rustc", "-V"], text=True).strip(),
                  metrics=METRICS, runs=rows, medians=medians(rows))
    print(json.dumps(result, indent=2))


def medians(rows):
    for key in ("rust", "icloudpd"):
        if len(rows[key]) != 5 or any(len(row) != 5 or not all(math.isfinite(x) and x > 0 for x in row) for row in rows[key]):
            sys.exit("incomplete measurements")
    return {key: list(map(statistics.median, zip(*runs))) for key, runs in rows.items()}


if __name__ == "__main__":
    if len(sys.argv) == 1:
        batch()
    elif len(sys.argv)==3 and sys.argv[1]=="--diagnose" and sys.argv[2] in ("normal","manual"):
        oracle(sys.argv[2])
    elif sys.argv[1:] == ["--oracle", "--paired"]:
        oracle(factor=5)
    elif sys.argv[1:] == ["--oracle"]:
        oracle()
    else:
        sys.exit("use ci/paired.sh for A/A and regression checks")
