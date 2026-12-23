"""Consume actual scanner reports, discarding excerpts and never uploading secret hits."""
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import tomllib

LANGUAGES = {"rust", "actions", "javascript", "python"}
SCANS = {"advisories", "bans", "licenses", "sources"}


def require(ok):
    if not ok:
        raise ValueError("security evidence incomplete or blocking")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory():
    packages = tomllib.loads(Path("Cargo.lock").read_text())["package"]
    crates = sorted(f"{p['name']}@{p['version']}:{p['checksum']}" for p in packages if "checksum" in p)
    require(len(crates) == len(packages) - 1 and len(crates) > 0)
    return crates


def sarif(report):
    require(report["version"] == "2.1.0")
    run, = report["runs"]
    driver = run["tool"]["driver"]
    require(driver["name"] == "CodeQL")
    groups = [driver, *run["tool"].get("extensions", [])]
    definitions = [r for g in groups for r in g.get("rules", [])]
    require(definitions)
    require(run.get("invocations"))
    for inv in run["invocations"]:
        for item in inv.get("toolExecutionNotifications", []):
            if item.get("level")=="error":
                key=item.get("descriptor",{}).get("id","unknown")
                print("Blocking diagnostic",key if re.fullmatch(r"[a-zA-Z0-9._/-]+",key) else "unknown")
        require(inv["executionSuccessful"] is True)
        require(not any(row.get("level") == "error" for row in inv.get("toolExecutionNotifications", [])))
    rules = {rule["id"]: rule for rule in definitions}
    require(len(rules) == len(definitions))
    blocked = False
    for hit in run["results"]:
        rule = rules[hit["ruleId"]]
        props = rule.get("properties", {})
        score = float(props.get("security-severity", 0))
        if re.fullmatch(r"[a-zA-Z0-9._/-]+", hit["ruleId"]):
            lines = [loc.get("physicalLocation", {}).get("region", {}).get("startLine")
                     for loc in hit.get("locations", [])]
            print("rule", hit["ruleId"], score, "lines", [n for n in lines if type(n) is int])
        blocked |= not (math.isfinite(score) and 0 <= score < 7)
        blocked |= hit.get("level", rule.get("defaultConfiguration", {}).get("level")) == "error"
        blocked |= "security" in props.get("tags", []) and "security-severity" not in props
    require(not blocked)
    return dict(rules=len(rules), findings=len(run["results"]))


def collect(root, jvm=False):
    reports = {}
    for path in (root / "sarif").glob("*.sarif"):
        name = path.stem
        require(name in ({"java"} if jvm else LANGUAGES) and name not in reports)
        print("Checking", name)
        reports[name] = dict(sha256=sha(path), **sarif(json.loads(path.read_bytes())))
    if jvm:
        return dict(code=reports)
    scan = root / "leaks.json"
    leaks = json.loads(scan.read_bytes())
    require(leaks == [])
    records = [json.loads(row) for row in (root / "deny.jsonl").read_text().splitlines() if row.strip()]
    summary, = [r["fields"] for r in records if r["type"] == "summary"]
    return dict(code=reports, crates=inventory(), dependency=summary, lock=sha(Path("Cargo.lock")),
                secrets=dict(count=len(leaks), sha256=sha(scan)), deny=sha(root / "deny.jsonl"))


def audit_jvm(data):
    require(set(data["code"])=={"java"})
    row=data["code"]["java"]
    require(type(row["rules"]) is int and row["rules"]>0)
    require(type(row["findings"]) is int and row["findings"]>=0)
    require(re.fullmatch("[a-f0-9]{64}",row["sha256"]))
    return ["jvm_scan"]


def audit(data):
    require(set(data["code"]) == LANGUAGES)
    require(data["crates"] == inventory() and data["lock"] == sha(Path("Cargo.lock")))
    require(set(data["dependency"]) == SCANS)
    for row in data["dependency"].values():
        require(row["errors"] == 0 and row["warnings"] == 0)
    for report in data["code"].values():
        require(type(report["rules"]) is int and report["rules"] > 0)
        require(type(report["findings"]) is int and report["findings"] >= 0)
    require(data["secrets"]["count"] == 0)
    for value in [data["secrets"]["sha256"], data["deny"], *(r["sha256"] for r in data["code"].values())]:
        require(re.fullmatch("[a-f0-9]{64}", value))
    return ["security_reports"]


if __name__ == "__main__":
    jvm = sys.argv[3:]==["jvm"]
    result = collect(Path(sys.argv[1]),jvm)
    print("CodeQL coverage", sorted(result["code"]))
    (audit_jvm if jvm else audit)(result)
    Path(sys.argv[2]).write_text(json.dumps(result, sort_keys=True))
