"""Simulate an unavailable primary, corrupt response, outage and corrupt cache."""
import hashlib
from pathlib import Path
import subprocess
import tempfile

script=Path("ci/binding/jars.sh").resolve()
with tempfile.TemporaryDirectory() as work:
    root=Path(work)
    lock=root/"ci/binding/jvm.lock"
    lock.parent.mkdir(parents=True)
    lock.write_text(hashlib.sha256(b"valid").hexdigest()+" sample.jar test/sample.jar\n")
    curl=root/"curl"
    curl.write_text("""#!/usr/bin/env bash
set -eu
echo call >> calls
printf partial > "${!#}"
if [[ $MODE == down || $* == *repo.maven.apache.org* ]]; then exit 22; fi
[[ $* == *https://maven-central.storage-download.googleapis.com/maven2/test/sample.jar* ]]
printf %s "$MODE" > "${!#}"
""")
    curl.chmod(0o700)
    def fetch(mode,count,ok):
        (root/"calls").write_text("")
        p=subprocess.run(["bash",script,"cache"],cwd=root,capture_output=True,timeout=10,
                         env=dict(PATH=work+":/usr/bin:/bin",MODE=mode))
        assert (p.returncode==0)==ok and (root/"calls").read_text()=="call\n"*count
        assert not list((root/"cache").glob(".fetch-*"))
    target=root/"cache/sample.jar"
    fetch("down",3,False)
    assert not target.exists()
    fetch("corrupt",2,False)
    assert not target.exists()
    fetch("valid",2,True)
    assert target.read_bytes()==b"valid"
    fetch("down",0,True)
    target.write_bytes(b"invalid")
    fetch("valid",0,False)
    print("Verified JVM fallback, total outage and digest mismatch handling")
