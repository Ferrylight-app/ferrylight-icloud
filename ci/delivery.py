"""Audit installed operations independently of reference comparisons and model tests."""
import hashlib
from pathlib import Path
import re

# An operation on a normalized gateway cannot stand in for direct provider behavior.
REQUIRED = {
    "gateway": "login challenge restore renewal logout account people upload albums mutation delta",
    "direct": "login challenge restore renewal logout account people upload albums mutation delta trash restore_deleted retention cleanup",
    "integration": "android_cloud_uniffi",
    "commands": "mobile_cli options automation",
}


def require(ok):
    if not ok:
        raise ValueError("invalid installed-client evidence")


def gateway(row, revision, archive):
    require(set(row) == set("archive exits favorite get members offsets original post program received "
                            "revision revisionNumber revoked source".split()))
    require(row["revision"] == revision and row["archive"] == hashlib.sha256(archive.read_bytes()).hexdigest())
    require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("program","source")))
    require(row["source"] == row["original"] == row["received"])
    require(row["revoked"] is True and row["favorite"] is True and type(row["members"]) is int and row["members"]==1)
    require(row["revisionNumber"]==5 and row["offsets"]==[0,65536,131072])
    require(row["get"]==["/libraries"]+["/account"]*3+["/pages"]*8)
    start, verify = "/session/start","/session/verify"
    reserve, append = "/uploads/reserve","/uploads/append"
    require(row["post"]==[start,start,verify,start,verify,start,start,verify,start,start,verify,
                          "/session/renew","/session/renew",reserve,reserve,reserve,append,append,reserve,append,append,"/uploads/commit",
                          "/uploads/lookup",reserve]+["/albums/modify"]*4+["/assets/modify","/session/logout"])
    plan = ("login:1 login:1 status:1 login:1 status:1 login:1 login:1 status:1 login:130 terminal:0 status:0 "
            "renew:1 renew:0 quota:1 quota:1 quota:0 upload:1 upload:1 cancel:130 upload:1 upload:0 upload:0 create:1 create:0 add:0 add:1 albums:0 "
            "favorite:0 favorite:1 snapshot:0 people:0 logout:0 status:1")
    require(all(type(code) is int for _,code in row["exits"]))
    require(row["exits"]==[[name,int(code)] for name,code in (step.split(":") for step in plan.split())])
    return {"gateway."+k for k in "login challenge restore renewal logout account people upload albums mutation delta".split()}


def missing(observed):
    required={f"{kind}.{op}" for kind,ops in REQUIRED.items() for op in ops.split()}
    require(observed <= required)
    return sorted(required-observed)


if __name__=="__main__":
    import os
    import gate
    root=Path("installed")
    who=gate.identity()
    needs=gate.decode(os.environ["PRODUCERS"])
    cases=gate.consume(root,"preview",who,needs)
    require("installed_gateway" in cases and "installed_host" in cases)
    observed=gateway(gate.decode((root/"delivery.json").read_bytes()),who["sha"],root/(gate.CRATE+".crate"))
    print("Installed gateway operations",sorted(observed))
    absent=missing(observed)
    for operation in absent:
        print("No validated installed product path for",operation)
    if absent:
        raise SystemExit("Delivery blocked. Regression coverage alone cannot establish product support.")
