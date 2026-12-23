"""Mutate argv and metadata without enabling disk or network options."""
import json
import random
from pathlib import Path
import subprocess
import sys

rng=random.Random(7401)
marker="synthetic-fault-canary"
sample=json.loads(Path("fixtures/library.json").read_text())
for i in range(512):
    field=rng.choice(["location","captionEnc","extendedDescEnc","assetDate","timeZoneOffset","isHidden"])
    bad=rng.choice([marker,{},[0]*9,None,1e99,-1e99,"\0","\uffff",True])
    sample["libraries"][1]["pages"][0]["changes"][0]["asset"]={field:{"value":bad}}
    flags=["--library","SharedSync-test","--id","a","--metadata"]
    if i%2:
        flags.insert(rng.randrange(len(flags)+1),rng.choice([marker,"--unknown","--size","--id","--metadata"]))
    result=subprocess.run([sys.argv[1],*flags],input=json.dumps(sample),text=True,capture_output=True,timeout=4)
    assert result.returncode in (0,1,2) and marker not in result.stdout+result.stderr
print("PASS 512 CLI argument and metadata mutations")
