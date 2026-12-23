"""One-way observations. Never serialize arguments, mail addresses, paths or streams."""
import hashlib
import json
import os
import re
import secrets
import subprocess
from functools import cache

UPSTREAM="7c6eb78437be996e15adb8716e23d187387dc518"
MOBILE="6cc05a48c0224d1d80d6fbcc3aee131a13fba2af"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def observation(result):
    code,out,err,effects=result
    if isinstance(out,str):
        out=out.encode()
    if isinstance(err,str):
        err=err.encode()
    return dict(code=code,out=digest(out),err=digest(err),
                effects=digest(json.dumps(effects,sort_keys=True,allow_nan=False).encode()))


def sample(group,case,reference,candidate):
    return dict(group=group,case=case,source=MOBILE if group=="mobile_cli" else UPSTREAM,
                reference=observation(reference),candidate=observation(candidate))


@cache
def revision():
    return subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()


def fingerprint(value):
    return digest(json.dumps(value,sort_keys=True,allow_nan=False,separators=(",",":")).encode())


def invocation(argv,inputs):
    # The random execution identifier is issued before dispatch. Operands
    # never leave the producer. Callers pass only public synthetic arguments.
    return dict(execution=secrets.token_hex(16),argv=fingerprint(argv),inputs=fingerprint(inputs),
                flags=[arg.split("=",1)[0] for arg in argv
                       if re.fullmatch(r"--?[a-z][a-z0-9-]*",arg.split("=",1)[0])])


def save(row,reference,candidate):
    if path:=os.environ.get("FL_COMPARISONS"):
        payload=dict(row,revision=revision(),runs=[reference,candidate])
        with open(path,"a",encoding="ascii") as output:
            print(json.dumps(dict(payload,binding=fingerprint(payload)),sort_keys=True,separators=(",",":")),file=output)


def compare(group,key,a,b,reference,candidate,events=None,timing=None):
    row=sample(group,key,a,b)
    if events is not None:
        row["events"]=events
    if timing is not None:
        row["timing"]=timing
    save(row,reference,candidate)
