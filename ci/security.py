"""Consume actual scanner reports, discarding excerpts and never uploading secret hits."""
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import subprocess
import os
from urllib.parse import unquote, urlsplit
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


def head():
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(os.getenv("EXPECTED_SHA", commit) == commit)
    return commit


def location(run, loc, commit):
    physical = loc["physicalLocation"]
    ref = physical["artifactLocation"]
    if "uri" not in ref:
        index = ref["index"]
        require(type(index) is int and index >= 0)
        ref = run["artifacts"][index]["location"]
    url = urlsplit(ref["uri"])
    require(url.scheme in ("", "file") and not (url.netloc or url.query or url.fragment))
    path = Path(unquote(url.path))
    if path.is_absolute():
        path = path.relative_to(Path.cwd())
    require(re.fullmatch(r"[a-zA-Z0-9_./-]+", str(path)) and ".." not in path.parts)
    require(path.resolve() == Path.cwd()/path and path.is_file())
    raw = subprocess.check_output(["git", "show", f"{commit}:{path}"], stderr=subprocess.DEVNULL)
    line = physical["region"]["startLine"]
    require(type(line) is int and 0 < line <= len(raw.splitlines()))
    require(raw == path.read_bytes())
    return [str(path), line, hashlib.sha256(raw).hexdigest()]


def projection(code, commit):
    runs = []
    for lang, row in sorted(code.items()):
        results = []
        for rule, severity, level, positions in row["alerts"]:
            locations = [dict(physicalLocation=dict(artifactLocation=dict(uri=path),
                         region=dict(startLine=line)), properties=dict(fileSha256=digest))
                         for path, line, digest in positions]
            results.append(dict(ruleId=rule, level=level, message=dict(text="Security review"),
                                properties={"security-severity": str(severity)}, locations=locations))
        runs.append(dict(tool=dict(driver=dict(name="CodeQL")),
                         versionControlProvenance=[dict(revisionId=commit,
                             repositoryUri="https://github.com/Ferrylight-app/ferrylight-icloud")],
                         properties=dict(language=lang, inputSarifSha256=row["sha256"],
                                         revisionSource=row["revisionSource"]), results=results))
    return dict(version="2.1.0", runs=runs)


def reconciliation(code, commit):
    counts = {}
    for lang, row in code.items():
        normalized = sorted(json.dumps([rule,int(score) if score == int(score) else score,level,positions],
                                       separators=(",",":")) for rule,score,level,positions in row["alerts"])
        counts[lang] = dict(source=row["sha256"], revisionSource=row["revisionSource"], rules=row["rules"], total=row["findings"],
                            locations=sum(len(a[3]) for a in row["alerts"]),
                            entries=[hashlib.sha256(entry.encode()).hexdigest() for entry in normalized])
    return dict(revision=commit, counts=counts)


def check_projection(root, data, commit):
    require(commit == head())
    for row in data["code"].values():
        require(row["revisionSource"] in ("checkout", "sarif"))
        for _, _, _, positions in row["alerts"]:
            for path, line, digest in positions:
                loc = dict(physicalLocation=dict(artifactLocation=dict(uri=path), region=dict(startLine=line)))
                require(location({}, loc, commit) == [path, line, digest])
    require((root/"review.sarif").read_bytes() == render(data["code"], commit))


def render(code, commit):
    return json.dumps(projection(code, commit), sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def sarif(report, on_block=None):
    require(report["version"] == "2.1.0")
    run, = report["runs"]
    commit = head()
    revisions = [item["revisionId"] for item in run.get("versionControlProvenance", []) if "revisionId" in item]
    require(all(rev == commit for rev in revisions))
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
    alerts = []
    blocked = False
    for hit in run["results"]:
        rule = rules[hit["ruleId"]]
        props = rule.get("properties", {})
        score = float(props.get("security-severity", 0))
        level = hit.get("level", rule.get("defaultConfiguration", {}).get("level", "warning"))
        if level not in ("none","note","warning") and re.fullmatch(r"[a-zA-Z0-9._/-]+", hit["ruleId"]):
            print("Blocking SARIF level", hit["ruleId"], score)
        require(level in ("none","note","warning","error"))
        blocked |= level == "error"
        if re.fullmatch(r"[a-zA-Z0-9._/-]+", hit["ruleId"]):
            positions = [location(run, loc, commit) for loc in hit.get("locations", [])]
            require(positions)
            print("rule", hit["ruleId"], score, level, positions)
            alerts.append([hit["ruleId"], score, level, positions])
        blocked |= not (math.isfinite(score) and 0 <= score < 7)
        blocked |= "security" in props.get("tags", []) and "security-severity" not in props
    require(len(alerts) == len(run["results"]))
    summary = dict(rules=len(rules), findings=len(alerts), alerts=sorted(alerts),
                revisionSource="sarif" if revisions else "checkout")
    if blocked and on_block is not None:
        on_block(summary)
    require(not blocked)
    return summary


def collect(root, jvm=False, diagnostic_root=Path("target/blocked")):
    reports = {}
    blockers=set()
    expected={"java"} if jvm else LANGUAGES
    rejected = {}
    for path in sorted((root / "sarif").glob("*.sarif")):
        name = path.stem
        require(name in ({"java"} if jvm else LANGUAGES) and name not in reports)
        print("Checking", name)
        captured=[]
        try:
            row=sarif(json.loads(path.read_bytes()),captured.append)
        except (ValueError,TypeError,KeyError,IndexError,OverflowError,OSError,subprocess.SubprocessError):
            frame = sys.exc_info()[2]
            while frame.tb_next and frame.tb_next.tb_frame.f_code.co_name != "require" and frame.tb_next.tb_frame.f_code.co_filename == __file__:
                frame = frame.tb_next
            print("Rejected scanner evidence", name, "validator line", frame.tb_lineno)
            rejected[name] = dict(line=frame.tb_lineno, sha256=sha(path))
            blockers.add(name)
            if not captured or any(not math.isfinite(alert[1]) for alert in captured[0]["alerts"]):
                continue
            row=captured[0]
        reports[name]=dict(sha256=sha(path),**row)
    if blockers or set(reports)!=expected:
        # Never seal a failure. Keep every independently validated projection
        # including zero findings and the input file digest for each language.
        diagnostic_root.mkdir(parents=True,exist_ok=True)
        revision=head()
        for lang,row in reports.items():
            (diagnostic_root/(lang+".sarif")).write_bytes(render({lang:row},revision))
        (diagnostic_root/"review.sarif").write_bytes(render(reports,revision))
        failure=dict(revision=revision,accepted=False,blocked=sorted(blockers),
                     missing=sorted(expected-set(reports)),code=reports)
        if jvm:
            failure["rejected"] = rejected
        if not jvm:
            failure["lock"]=sha(Path("Cargo.lock"))
            for key,filename in (("leaks","leaks.json"),("deny","deny.jsonl")):
                path=root/filename
                if path.is_file():
                    failure[key]=sha(path)
            if "leaks" in failure:
                leaks=json.loads((root/"leaks.json").read_bytes())
                require(isinstance(leaks,list))
                failure["leakCount"]=len(leaks)
            if "deny" in failure:
                records=[json.loads(line) for line in (root/"deny.jsonl").read_text().splitlines() if line.strip()]
                summary,=[r["fields"] for r in records if r["type"]=="summary"]
                failure["dependency"]={k:{field:int(summary[k][field]) for field in ("warnings","errors")} for k in SCANS}
        (diagnostic_root/"blocked.json").write_text(json.dumps(failure,sort_keys=True,allow_nan=False))
        raise ValueError("security evidence incomplete or blocking")
    if jvm:
        return dict(code=reports)
    scan = root / "leaks.json"
    leaks = json.loads(scan.read_bytes())
    require(leaks == [])
    records = [json.loads(row) for row in (root / "deny.jsonl").read_text().splitlines() if row.strip()]
    summary, = [r["fields"] for r in records if r["type"] == "summary"]
    return dict(code=reports, crates=inventory(), dependency=summary, lock=sha(Path("Cargo.lock")),
                secrets=dict(count=len(leaks), sha256=sha(scan)), deny=sha(root / "deny.jsonl"))


def audit_alerts(row):
    require(len(row["alerts"]) == row["findings"])
    for rule, severity, level, positions in row["alerts"]:
        require(re.fullmatch(r"[a-zA-Z0-9._/-]+", rule))
        require(level in ("none","note","warning"))
        require(type(severity) in (float, int) and 0 <= severity < 7)
        require(positions)
        for path, line, digest in positions:
            require(type(line) is int and line > 0 and re.fullmatch("[a-f0-9]{64}", digest))


def audit_jvm(data):
    require(set(data["code"])=={"java"})
    row=data["code"]["java"]
    audit_alerts(row)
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
        audit_alerts(report)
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
    out = Path(sys.argv[2]).parent
    (out/"review.sarif").write_bytes(render(result["code"], head()))
    check_projection(out, result, head())
    Path(sys.argv[2]).write_text(json.dumps(result, sort_keys=True))
