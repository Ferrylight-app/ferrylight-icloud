"""Measure reference parser behavior separately from client implementation coverage."""
import argparse
import contextlib
import io
from pathlib import Path
import tempfile
from unittest.mock import patch

import icloudpd.cli as cli
from option_schema import schema

assert schema()==Path("clients/options.json").read_text()


def parse(args):
    with contextlib.redirect_stderr(io.StringIO()),contextlib.redirect_stdout(io.StringIO()), \
         patch("socket.socket.connect",side_effect=AssertionError("network")):
        try:
            return cli.parse(args)
        except (SystemExit,argparse.ArgumentError,ValueError):
            return None


with tempfile.TemporaryDirectory() as work:
    stub = Path(work)/"list"
    stub.write_text("test.jpg\t4\t1700000000\n")
    examples=dict(size="medium",live_photo_size="thumb",recent="3",until_found="4",smtp_port="2525",
                  folder_structure="none",live_photo_mov_filename_policy="original",align_raw="alternative",
                  file_match_policy="name-id7",skip_created_before="2020-01-01",skip_created_after="2020-01-02",
                  keep_icloud_recent_days="4",delete_list=str(stub),delete_list_max="2",temp_suffix=".tmp",
                  log_level="info",threads_num="3",domain="cn",watch_with_interval="2",password_provider="webui",
                  mfa_provider="webui",webui_host="127.0.0.1")
    names=dict(size="sizes",album="albums",exclude_filename="exclude_filenames",
               password_provider="password_providers",mfa_no_auto_push="mfa_auto_push")
    initial=["-u","alice"]
    baseline=parse(initial)
    seen=set()
    for line in Path("docs/options.md").read_text().splitlines()[7:]:
        key,aliases,contract,_=line.split(" | ")
        key=key.removeprefix("options_")
        field=names.get(key,key)
        assert key not in seen
        seen.add(key)
        for flag in aliases.split():
            boolean="action='store_true'" in contract
            args=[] if key=="username" else initial
            values=[] if boolean else [examples.get(key,"synthetic")]
            parsed=parse([*args,flag,*values])
            assert parsed is not None,key
            def get(result):
                global_cfg, users=result
                return getattr(global_cfg,field) if hasattr(global_cfg,field) else getattr(users[0],field)
            assert get(parsed)!=get(baseline),key
            if boolean:
                assert parse([*args,flag+"=bad"]) is None,key
            else:
                assert parse([*args,flag]) is None,key
    assert len(seen)==66
    print("PASS 66 reference option effects, aliases and malformed inputs with no engine")

# Compare malformed invocations in actual processes with no working vault.
import os
import subprocess
import sys
from observations import compare,invocation

with tempfile.TemporaryDirectory() as work:
    root=Path(work)
    env=dict(PATH=work,HOME=work,DBUS_SESSION_BUS_ADDRESS="unix:path="+work+"/no-socket")
    runs=0
    for line in Path("docs/options.md").read_text().splitlines()[7:]:
        key,aliases,contract,status=line.split(" | ")
        for alias in aliases.split():
            bad=[alias+"=bad" if "action='store_true'" in contract else alias]
            initial=[] if key=="options_username" else ["-u","alice"]
            assert parse(initial+bad) is None
            commands=[[str(Path("target/debug/ferrylight-"+binary).resolve()),*initial]
                      for binary in ("cloud","fetch")]
            if status.startswith("fixture "):
                adapter=status.split()[1]
                args=["-u","fixture-user"]
                if adapter=="mirror":
                    args.extend(["-d",work,"--library","SharedSync-one","--folder-structure","none","--dry-run"])
                    if alias!="--prune-orphans":
                        args.append("--prune-orphans")
                else:
                    args=["--client",str(root/"absent"),"--test-ca",str(root/"no-ca"),"-u","fixture-login"]
                    args.extend(["--auth-only"] if adapter=="automation" else ["-d",work,"--dry-run"])
                commands.append([sys.executable,"-I",str(Path("clients/"+adapter+".py").resolve()),*args])
            baseline=invocation(["icloudpd",*initial,*bad],"malformed")
            output,errors=io.StringIO(),io.StringIO()
            with contextlib.redirect_stderr(errors),contextlib.redirect_stdout(output), \
                    patch.object(sys,"argv",["icloudpd",*initial,*bad]), \
                    patch("socket.socket.connect",side_effect=AssertionError("network")):
                try:
                    code=cli.cli()
                except SystemExit as exc:
                    code=exc.code
            assert code==2
            for cmd in commands:
                p=subprocess.run(cmd+bad,env=env,cwd=work,capture_output=True,stdin=subprocess.DEVNULL,timeout=10)
                assert p.returncode==2 and not p.stdout and p.stderr==b"Invalid arguments\n",alias
                assert not list(root.iterdir())
                runs+=1
            mode=status.split()[1] if status.startswith("fixture ") else "cloud" if status.startswith("direct") else "gateway"
            cmd=[sys.executable,"-I",str(Path("clients/downloader.py").resolve()),
                 str(Path("target/debug").resolve()),mode,*initial]
            trial=invocation(cmd+bad,"malformed")
            p=subprocess.run(cmd+bad,env=env,cwd=work,capture_output=True,stdin=subprocess.DEVNULL,timeout=10)
            assert p.returncode==code==2 and not list(root.iterdir())
            assert (p.stdout,p.stderr)==(output.getvalue().encode(),errors.getvalue().encode()),alias
            compare("options",alias+".error",(code,output.getvalue(),errors.getvalue(),[]),
                    (p.returncode,p.stdout,p.stderr,sorted(v.name for v in root.iterdir())),baseline,trial)
    assert runs==173,runs
    print("PASS 173 malformed invocations across native clients and fixture adapters")
    # Arbitrary rejected operands must never appear in diagnostics. Check every
    # switch and the three sensitive value flags before any process starts.
    canary=os.urandom(24).hex()
    for line in Path("docs/options.md").read_text().splitlines()[7:]:
        key,aliases,contract,status=line.split(" | ")
        if "action='store_true'" not in contract and key not in ("options_password","options_smtp_password"):
            continue
        for alias in aliases.split():
            cmd=[sys.executable,"-I",str(Path("clients/downloader.py").resolve()),work,"gateway","-u","alice"]
            p=subprocess.run(cmd+[alias+"="+canary],env=env,cwd=work,capture_output=True,stdin=subprocess.DEVNULL,timeout=10)
            assert p.returncode==2 and canary.encode() not in p.stdout+p.stderr
            if "action='store_true'" in contract:
                expected="argument "+"/".join(aliases.split())+": ignored explicit argument '<redacted>'\n"
                assert p.stdout==expected.encode() and not p.stderr
            else:
                assert (p.stdout,p.stderr)==(b"",b"Invalid arguments\n")
            assert not list(root.iterdir())

    for flag in ("--dry-run","-l","--webui-api","--help"):
        for operand in ("false","0","off","unknown","bad\n","false@example.invalid","yes="+canary):
            args=["-u","bob","--no-progress-bar",flag+"="+operand]
            cmd=[sys.executable,"-I",str(Path("clients/downloader.py").resolve()),work,"gateway"]
            p=subprocess.run(cmd+args,env=env,cwd=work,capture_output=True,timeout=10)
            assert p.returncode==2 and not p.stderr and not list(root.iterdir())
            if operand in ("false","0","off","unknown"):
                with contextlib.redirect_stdout(io.StringIO()) as out, patch.object(sys,"argv",["icloudpd",*args]), \
                        patch("socket.socket.connect",side_effect=AssertionError("network")):
                    assert cli.cli()==2
                assert p.stdout==out.getvalue().encode()
            else:
                assert p.stdout.endswith(b"'<redacted>'\n")


# Run the pinned CLI for real, including the default invocation and both
# conflict orders. Keep the upstream version separate from the product.
import hashlib
with tempfile.TemporaryDirectory() as work:
    for args,status,expected in (
            ([],0,"48164be536e0926a1bf3093c189ff431a0f01a82abe34dcfc52c5273c89e3ca0"),
            (["--help"],0,"48164be536e0926a1bf3093c189ff431a0f01a82abe34dcfc52c5273c89e3ca0"),
            (["--version"],0,"195ed9d7f7a446d88417071facaf96d82de0e68281c061db2e14fac9917ee580"),
            (["--help","--version"],2,hashlib.sha256(b"argument --version: not allowed with argument --help/-h\n").hexdigest()),
            (["--version","--help"],2,hashlib.sha256(b"argument --help/-h: not allowed with argument --version\n").hexdigest())):
        entry="import sys;sys.argv[0]='icloudpd';from icloudpd.cli import cli;sys.exit(cli())"
        p=subprocess.run([sys.executable,"-B","-c",entry,*args],cwd=work,stdin=subprocess.DEVNULL,
                         env=dict(HOME=work,PATH=work,TZ="UTC",COLUMNS="80",LC_ALL="C.UTF-8",
                                  PYTHONPATH=os.environ["PYTHONPATH"]),timeout=15,capture_output=True)
        assert not list(Path(work).iterdir()) and not p.stderr
        assert p.returncode==status and hashlib.sha256(p.stdout).hexdigest()==expected
