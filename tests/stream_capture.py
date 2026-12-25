"""Append digests of child pipes before formatting. Never persist raw streams."""
import hashlib
import json
import os
from pathlib import Path


def footprint(r):
    # The producer appends this before releasing a trial to the report builder.
    # Action outputs independently commit the two journals and both reports.
    return hashlib.sha256(json.dumps(r,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def observation(group,name,side,row):
    write("observation",[group,name,side,row["id"]],row["status"],footprint(row),row["source"])


def record(group,key,status,out,err):
    write(group,key,status,hashlib.sha256(out).hexdigest(),hashlib.sha256(err).hexdigest())


def write(group,key,status,out,err):
    # Kept outside the mutable comparison report and sealed separately by preview.
    if "FL_STREAMS" not in os.environ:
        return  # isolated helper runs cannot qualify without the external witness
    header=[os.environ[k] for k in ("EXPECTED_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT")]
    row=[*header,group,key,status,out,err]
    with Path(os.environ["FL_STREAMS"]).open("a") as sink:
        sink.write(json.dumps(row,separators=(",",":"))+"\n")
