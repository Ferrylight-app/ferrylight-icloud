"""Mutation tests for the sealed producer. Never modify the uploaded preview."""
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile

import gate
import option_audit
import stop_audit
import stream_capture


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise RuntimeError("accepted forged evidence in " + fn.__name__)


def test_stops(report, native):
    stop_audit.audit(report, native)
    for name, rows in report["cases"].items():
        reject(stop_audit.audit, dict(report, cases={name: rows}), native)
        reject(stop_audit.audit, dict(report, cases={**report["cases"], name: rows[:-1]}), native)
        for row in rows:
            steps = row["steps"]
            row["steps"] = steps[:-1]
            reject(stop_audit.audit, report, native)
            row["steps"] = steps
            for step in steps:
                for key, value in (("id", steps[-1]["id"] if step is steps[0] else steps[0]["id"]),
                                   ("stop", False), ("held", step["held"] + ["asset.JPG"]),
                                   ("status", 9), ("writes", 1), ("preserved", False), ("calls", step["calls"][:-1])):
                    old = step[key]
                    step[key] = value
                    reject(stop_audit.audit, report, native)
                    step[key] = old


def replace_reference_digest(root, native, key, before, after):
    # The disposable reference journal binds the pipe and the public row separately.
    path = root/"reference-streams.jsonl"
    lines = path.read_bytes().splitlines(keepends=True)
    header = [native[k] for k in ("revision", "run", "attempt")]
    prefix = header + key
    matches = [i for i, line in enumerate(lines) if gate.decode(line)[:5] == prefix]
    gate.require(len(matches) == 1 and before != after)
    index = matches[0]
    gate.require(lines[index] == gate.encode(prefix + before) + b"\n")
    lines[index] = gate.encode(prefix + after) + b"\n"
    path.write_bytes(b"".join(lines))


def test_adp(root, native, witness):
    name = "adp-web-access"
    inputs = [root / ("option-" + role + ".json") for role in ("reference", "installed")]
    reports = [gate.decode(p.read_bytes()) for p in inputs]
    option_audit.audit(reports, native, witness)
    for side in range(2):
        for key, value in (("side", bool(side)), ("raw", "a"*64), ("id", "b"*32),
                           ("out", "c"*64), ("source", "0"*64), ("server", []), ("lines", 0)):
            bad = copy.deepcopy(witness)
            bad["cases"][name][side][key] = value
            reject(option_audit.audit, reports, native, bad)
        ref, installed = copy.deepcopy(reports)
        row = ref["cases"][name][side]
        row["raw"] = "0"*64
        row["stream"] = gate.digest(json.dumps([row[k] for k in ("id", "source", "raw", "out")]).encode())
        reject(option_audit.audit, [ref, installed], native, witness)
        inputs[0].write_bytes(gate.encode(ref))
        installed["reference"] = gate.digest(inputs[0].read_bytes())
        inputs[1].write_bytes(gate.encode(installed))
        reject(option_audit.check, root, native, gate.decode)
    # Once the independent receipt itself is forged too, an internal checksum
    # cannot authenticate it. The original producer output must remain fixed.
    changed = copy.deepcopy(witness)
    changed["cases"][name][1]["raw"] = row["raw"]
    (root/"adp-witness.json").write_bytes(gate.encode(changed))
    option_audit.audit([ref, installed], native, changed)
    reject(option_audit.check, root, native, gate.decode)
    original = reports[0]["cases"][name][1]
    replace_reference_digest(root, native, ["option", [row["id"], name, 1, row["source"]]],
                             [row["status"], original["raw"], row["err"]],
                             [row["status"], row["raw"], row["err"]])
    reject(option_audit.check, root, native, gate.decode)

    def observation(r):
        return [r["status"], stream_capture.footprint(r, "option", name, 1), r["source"]]

    replace_reference_digest(root, native, ["observation", ["option", name, 1, row["id"]]],
                             observation(original), observation(row))
    option_audit.check(root, native, gate.decode)


def test(source, anchor, adp):
    who = gate.identity()
    needs = {"preview": {"result": "success", "outputs": {"digest": anchor, "adp": adp}}}
    gate.consume(source, "preview", who, needs)
    with tempfile.TemporaryDirectory() as work:
        root = shutil.copytree(source, Path(work)/"preview")
        read = lambda name: gate.decode((root/name).read_bytes())
        native = read("direct.json")
        test_stops(read("policy-stops.json"), native)
        test_adp(root, native, read("adp-witness.json"))
        # Original seal and ADP still match the old report, but the files differ.
        original = gate.verify((root/"report.json").read_bytes(), anchor, who, "preview")
        rebuilt = gate.evidence(root, "preview", who)
        gate.require(original["files"]["adp-witness.json"] == adp and original != rebuilt)
        reject(gate.consume, root, "preview", who, needs)

        # A rebuilt report no longer matches the original producer digest.
        forged = gate.encode(rebuilt)
        reject(gate.verify, forged, anchor, who, "preview")
        (root/"report.json").write_bytes(forged)
        reject(gate.consume, root, "preview", who, needs)
        # Even with a synthetic report digest, the independent ADP anchor rejects it.
        simulated = copy.deepcopy(needs)
        simulated["preview"]["outputs"]["digest"] = gate.digest(forged)
        gate.require(gate.verify(forged, gate.digest(forged), who, "preview") == rebuilt)
        gate.require(rebuilt["files"]["adp-witness.json"] != adp)
        reject(gate.consume, root, "preview", who, simulated)


if __name__ == "__main__":
    test(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
