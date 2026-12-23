"""Public replay consumer. Compare the host CLI and standalone emulator executable."""
import json
from pathlib import Path
import subprocess
import sys

payload=Path("fixtures/library.json").read_bytes()
library=["--library","SharedSync-test"]
asset=library+["--id","a"]
cases=[
    (["--list-libraries"],payload,0),
    ([],payload,1),
    (library,payload,0),
    (asset,payload,0),
    (asset+["--size","live-original"],payload,0),
    (asset+["--metadata"],payload,0),
    (asset,payload.replace(b'"bc"',b'"xx"'),1),
    (library,payload.replace(b'"base": "t1"',b'"base": "wrong"'),1),
    (library,payload.replace(b'"next": "p2"',b'"next": "loop"'),1),
]
for args,body,status in cases:
    def call(prefix):
        p=subprocess.run(prefix+args, input=body, capture_output=True, timeout=15)
        assert p.returncode==status,(args,p.returncode)
        return p.returncode,p.stdout,p.stderr
    reference=call([sys.argv[1]])
    if len(sys.argv)>2:
        assert reference==call(["adb","shell","-T","/data/local/tmp/replay"])
if len(sys.argv)>2:
    print("PASS Android replay, changes and integrity against Linux")
