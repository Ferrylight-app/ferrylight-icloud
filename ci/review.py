"""Bind independent public review to the inspected revision without a write token."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess

REPO = "Ferrylight-app/ferrylight-icloud"
AUTHOR_ID = 28957303


# The CI disposition below is a reproducible check of a test configuration,
# never a human approval. Any change in the exercised sources requires triage.
PROBE = "tests/webview/SessionProbe.java"
SOURCE = "8fb4c0c1de7a8eb6a04751bd1eb79325d9efac0eb9f1c6323b511168433f1ba2"
CONTEXT = "1cb1757f0258fc60124abf1341fdc28d4fddaffc152234cfd7a913841382e747"
INPUTS = ["src", "tests", "clients", "Cargo.toml", "Cargo.lock", "ci/webview.sh",
          "ci/platform.sh", ".github/workflows/verify.yml"]
RULES = {"java":120, "actions":23, "javascript":103, "python":50, "rust":29}


def fixture_context(revision):
    if revision != subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip():
        return False
    tree = subprocess.check_output(["git","ls-tree","-r",revision,"--",*INPUTS])
    if hashlib.sha256(tree).hexdigest()!=CONTEXT or subprocess.run(
            ["git","diff","--quiet",revision,"--",*INPUTS]).returncode:
        return False
    if subprocess.check_output(["git","ls-files","--others","--","tests/webview"]):
        return False
    return hashlib.sha256(Path(PROBE).read_bytes()).hexdigest()==SOURCE


def disposition(data, context):
    expected=["java/android/missing-certificate-pinning",5.9,"warning",[[PROBE,34,SOURCE]]]
    if (data["repository"]!=REPO or data["leaks"]!=0 or set(data["code"])!=set(RULES)
            or set(data["dependencies"])!={"licenses","advisories","sources","bans"}
            or any(row["errors"] or row["warnings"] for row in data["dependencies"].values())):
        return False
    for lang,minimum in RULES.items():
        row=data["code"][lang]
        allowed=[expected] if lang=="java" else []
        if (row["rules"]<minimum or row["findings"]!=len(allowed) or row["alerts"]!=allowed
                or row["revisionSource"] not in ("checkout","sarif")):
            return False
    return context(data["revision"])


def statement(who, roots):
    # Raw SARIF contains invocation timestamps. Bind the stable scanner results
    # and full reviewed tree while still verifying every fresh producer digest.
    def read(job, name):
        return json.loads((roots[job]/name).read_bytes())
    main = read("security", "security.json")
    jvm = read("jvm-scan", "jvm.json")
    code = {name: {key: counts[key] for key in ("rules", "findings", "alerts", "revisionSource")}
            for name, counts in {**main["code"], **jvm["code"]}.items()}
    package = read("preview", "report.json")["files"]["ferrylight-icloud-0.1.0.crate"]
    return dict(repository=who["repository"], revision=who["sha"], crate=package,
                lock=main["lock"], code=code, dependencies=main["dependency"],
                leaks=main["secrets"]["count"])


def message(data):
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return "Ferrylight security review v1 " + hashlib.sha256(raw).hexdigest()


def approved(reviews, data, reviewer, author):
    if (type(reviewer) is not int or reviewer <= 0 or reviewer in (AUTHOR_ID, author)
            or data["repository"] != REPO or not re.fullmatch("[0-9a-f]{40}", data["revision"])):
        return False
    rows = [r for r in reviews if r["user"]["id"] == reviewer and r["state"] != "COMMENTED"]
    if not rows:
        return False
    last = rows[-1]
    return (last["state"] == "APPROVED" and last["user"]["type"] == "User"
            and last["author_association"] in ("MEMBER", "OWNER", "COLLABORATOR")
            and last["commit_id"] == data["revision"] and last["body"].strip() == message(data))


def check(who, roots):
    data = statement(who, roots)
    if not disposition(data, fixture_context):
        print("Unresolved finding, changed test fixture or incomplete scan")
        return False
    print("Verified test-only loopback with isolated trust roots, no proxy or redirect", CONTEXT)
    print("Security evidence digest", message(data).split()[-1])
    key = os.getenv("SECURITY_REVIEWER_ID", "")
    if key == "":
        print("Automated checks only. Independent pre-release assessment remains separate.")
        return True
    print("Required review body", message(data))
    if not re.fullmatch("[1-9][0-9]{0,15}", key) or os.getenv("GITHUB_EVENT_NAME") != "pull_request":
        return False
    pr = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())["pull_request"]
    if (pr["base"]["repo"]["full_name"] != REPO or pr["head"]["repo"]["full_name"] != REPO
            or pr["head"]["sha"] != data["revision"] or type(pr["number"]) is not int):
        return False
    conn = http.client.HTTPSConnection("api.github.com", timeout=10)
    try:
        # Refuse truncation, redirects, missing permissions or an unavailable API.
        conn.request("GET", f"/repos/{REPO}/pulls/{pr['number']}/reviews?per_page=100",
                     headers={"User-Agent": "Ferrylight-review-verifier"})
        response = conn.getresponse()
        if response.status != 200 or response.getheader("Link"):
            return False
        raw = response.read(1048577)
        if len(raw) > 1048576:
            return False
        return approved(json.loads(raw), data, int(key), pr["user"]["id"])
    finally:
        conn.close()
