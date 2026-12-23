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
catalog=json.loads(payload)
pages=catalog["libraries"][1]["pages"]
pages.pop()
pages[0]["albums"]=[dict(id="trip",kind="album",name="Trip",members=["b","a"])]
pages[0]["changes"][0]["groups"]=[dict(id="pet",kind="pet")]
catalog["account"]=dict(owner="local",participants=["private-marker"],capacity=100,used=21,status=200)
data=json.dumps(catalog).encode()
cases.extend([
    (library+["--album","trip"],data,0),
    (library+["--list-albums"],data,0),
    (library+["--list-groups"],data,0),
    (["--storage","local"],data,0),
    (["--storage","other"],data,1),
    (library+["--album","missing"],data,1),
    (library+["--skip-photos","--skip-videos"],data,1),
])
for args,body,status in cases:
    def call(prefix):
        p=subprocess.run(prefix+args, input=body, capture_output=True, timeout=15)
        assert p.returncode==status,(args,p.returncode)
        return p.returncode,p.stdout,p.stderr
    reference=call([sys.argv[1]])
    assert b"private-marker" not in reference[1]+reference[2]
    if args==library+["--album","trip"]:
        assert json.loads(reference[1])==["b","a"]
    if args==library+["--list-groups"]:
        assert json.loads(reference[1])==[dict(id="pet",kind="pet",members=["a"],cover="a")]
    if args==["--storage","local"]:
        assert json.loads(reference[1])==dict(capacity=100,used=21,available=79)
    if len(sys.argv)>2:
        assert reference==call(["adb","shell","-T","/data/local/tmp/replay"])
if len(sys.argv)>2:
    print("PASS Android replay, changes and integrity against Linux")
