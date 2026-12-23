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
if [[ $MODE == down ]]; then exit 22; fi
if [[ $* == *maven-central.storage-download.googleapis.com* ]]; then
    if [[ $MODE == redirect ]]; then printf 302; exit 0; fi
    if [[ $MODE == partial ]]; then printf 206; exit 0; fi
    exit 22
fi
[[ $* == *https://repo.maven.apache.org/maven2/test/sample.jar* ]]
printf 200
if [[ $MODE == redirect || $MODE == partial ]]; then MODE=valid; fi
printf %s "$MODE" > "${!#}"
""")
    curl.chmod(0o700)
    def fetch(mode,count,ok):
        (root/"calls").write_text("")
        p=subprocess.run(["bash",script,"cache"],cwd=root,capture_output=True,timeout=10,
                         env=dict(PATH=work+":/usr/bin:/bin",MODE=mode))
        assert (p.returncode==0)==ok and (root/"calls").read_text()=="call\n"*count
        assert not list((root/"cache").glob(".fetch-*"))
        text=p.stdout.decode()
        assert "artifact=sample.jar" in text and "expected="+hashlib.sha256(b"valid").hexdigest() in text
        assert "partial" not in text and "corrupt" not in text
        if mode in ("redirect","partial"):
            status="302" if mode=="redirect" else "206"
            assert "source=transport-0 host=maven-central.storage-download.googleapis.com status="+status+" bytes=7" in text
        if mode=="corrupt":
            assert "source=download host=repo.maven.apache.org status=200 bytes=7" in text
            assert "actual="+hashlib.sha256(b"corrupt").hexdigest() in text
        if not count:
            assert "source=cache host=local status=n/a" in text
        if count==3:
            assert text.count("source=transport-22")==3
    target=root/"cache/sample.jar"
    fetch("down",3,False)
    assert not target.exists()
    fetch("corrupt",2,False)
    assert not target.exists()
    for response in ("redirect","partial"):
        fetch(response,2,True)
        assert target.read_bytes()==b"valid"
        target.unlink()
    fetch("valid",2,True)
    assert target.read_bytes()==b"valid"
    fetch("down",0,True)
    target.write_bytes(b"invalid")
    fetch("valid",0,False)
    print("Verified JVM fallback, total outage and digest mismatch handling")
