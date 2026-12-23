"""Public noninteractive contract. Optional isolated reference executable stays outside CI."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

CASES = [
    ["--help"], [], ["unknown"], ["session"], ["session","other"], ["session","login"],
    ["session","login","x"], ["contract-check"], ["contract-check","--upload","missing"], ["login"],
    ["live-check"], ["live-check","--storage"], ["live-check","--albums"], ["live-check","--people"],
    ["live-check","--relogin"], ["live-check","--bad"], ["fixtures"],
]


def run(command, args):
    with tempfile.TemporaryDirectory() as work:
        result=subprocess.run([str(Path(command).resolve(strict=True)),*args],cwd=work,
                              env={"HOME":work,"PATH":"/usr/bin:/bin"},stdin=subprocess.DEVNULL,
                              capture_output=True,timeout=20)
        assert not list(Path(work).iterdir())
        return result.returncode,result.stdout,result.stderr


def shape(result):
    code,out,err=result
    return code,bool(out),bool(err)


if __name__=="__main__":
    assert len(sys.argv) in (2,3)
    exact=0
    for args in CASES:
        result=run(sys.argv[1],["--mobile",*args])
        expected=(0,True,False) if args==["--help"] else (1 if args==["session","login"] else 2,False,True)
        assert shape(result)==expected
        if len(sys.argv)==3:
            baseline=run(sys.argv[2],args)
            assert shape(baseline)==expected
            exact+=int(result==baseline)
    for name in ("missing","session-name","path/to/input"):
        code,out,err=run(sys.argv[1],["--mobile","contract-check","--session",name])
        result=json.loads(out)
        assert not err and code==result["exitCode"]==4 and result["status"]=="reauth_required"
        assert name.encode() not in out
    for name in ("a","b","a"*256):
        for prefix in (["session"],["session","login"],["live-check"],["contract-check"]):
            code,out,err=run(sys.argv[1],["--mobile",*prefix,"never-echo-"+name])
            assert code==2 and not out and err.startswith(b"Usage: ") and b"never-echo" not in err
    if len(sys.argv)==3:
        print(f"Reference matched 17 exit and stream presence checks. Exact streams {exact}/17")
        assert exact==len(CASES)
    else:
        print("PASS 17 noninteractive mobile command exit and stream presence checks")
