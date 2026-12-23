"""Bind independent public review to the inspected revision without a write token."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re

REPO = "Ferrylight-app/ferrylight-icloud"
AUTHOR_ID = 28957303


def statement(who, roots):
    # Raw SARIF contains invocation timestamps. Bind the stable scanner results
    # and full reviewed tree while still verifying every fresh producer digest.
    def read(job, name):
        return json.loads((roots[job]/name).read_bytes())
    main = read("security", "security.json")
    jvm = read("jvm-scan", "jvm.json")
    code = {name: {key: counts[key] for key in ("rules", "findings", "alerts")}
            for name, counts in {**main["code"], **jvm["code"]}.items()}
    package = read("preview", "report.json")["files"]["ferrylight-icloud-0.1.0.crate"]
    return dict(repository=who["repository"], revision=who["sha"], crate=package,
                lock=main["lock"], code=code, dependencies=main["dependency"],
                leaks=main["secrets"]["count"], unresolved_high=0, unresolved_critical=0)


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
    print("Independent reviewer input", json.dumps(data, sort_keys=True))
    print("Required review body", message(data))
    key = os.getenv("SECURITY_REVIEWER_ID", "")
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
