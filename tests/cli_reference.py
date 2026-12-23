"""Invoke the pinned parser with the upstream engine replaced before entry."""
import argparse
from pathlib import Path
import contextlib
import io
import sys
import subprocess
from unittest.mock import patch
import icloudpd.cli as reference


def expected(flags):
    with patch.object(reference, "run_with_configs", return_value=0), \
         patch("socket.socket.connect", side_effect=AssertionError("unexpected network")), \
         patch.object(sys, "argv", ["icloudpd", "-u", "alice", *flags]), \
         contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            return reference.cli()
        except SystemExit as error:
            return error.code


if __name__ == "__main__":
    from network import run, probes
    options = Path("docs/options.md").read_text().splitlines()[7:]
    declared = [line.split(" | ")[1].split() for line in options]
    actual = []
    for prepare in (reference.add_options_for_user, reference.add_user_option, reference.add_global_options):
        parser = prepare(argparse.ArgumentParser(add_help=False))
        actual.extend(action.option_strings for action in parser._actions if action.option_strings)
    assert len({line.split(" | ")[0] for line in options}) == 66
    assert len(actual) == 66 and sorted(actual) == sorted(declared)
    print("PASS 66 option groups and aliases against upstream parser")
    with run() as host:
        count = 0
        for flags in [
            ["--auth-only","--watch-with-interval","1"], ["-l","--watch-with-interval","1"],
            ["-d",host,"--only-print-filenames","--watch-with-interval","1"], ["--list-libraries","--watch-with-interval","0"],
            ["--list-libraries","--watch-with-interval","1"], ["-d",host,"--dry-run","--watch-with-interval","0"],
            ["-d",host,"--dry-run","--watch-with-interval","-1"],
            ["-d", host, "--threads-num", "3", "--dry-run"], ["-d", host, "--threads-num", "bad"],
            ["-d", host, "--ignore-indexing-state", "--dry-run"], ["-d", host, "--size=medium", "--dry-run"],
            [], ["--auth-only"], ["--list-albums"], ["-l"], ["--list-libraries"],
            ["-d", host, "--dry-run"], ["--directory", host, "--skip-photos", "--skip-videos"],
            ["-d", host, "--recent", "-1"], ["-d", host, "--recent", "0"],
            ["-d", host, "--until-found", "bad"], ["-d", host, "--size", "missing"],
            ["-d", host, "--live-photo-size", "alternative"], ["-d", host, "--dry-run", "--size", "ORIGINAL", "--size", "thumb"],
            ["-d", host, "--only-print-filenames", "--skip-videos", "--skip-live-photos", "--no-progress-bar"],
            ["-d", host, "--dry-run", "--force-size", "--library", "PrimarySync", "--live-photo-size", "MEDIUM"],
        ]:
            code = expected(flags)
            result = subprocess.run([sys.argv[1], "-u", "alice", "--session", host + "/session",
                                     "--allow-loopback", *flags], input=probes().encode(), capture_output=True, timeout=5)
            assert result.returncode == code, (flags, code, result.returncode)
            count += 1
        print(f"PASS {count} CLI statuses against icloudpd parser with engine stubbed")
    import batch
    batch.exercise(sys.argv[1], reference.parse)
    print("PASS upstream user defaults and overrides against ordered gateway plans")
    import itertools
    import network as net
    import collections
    results=collections.Counter()
    with net.run() as host:
        root=Path(host)
        original={x.name:x.read_bytes() for x in root.iterdir()}
        for mode,selection,options in itertools.product(
               [['--dry-run'],['--only-print-filenames']],
               [[],['--skip-photos'],['--skip-videos'],['--recent','1'],['--until-found','1'],['--skip-live-photos']],
               [[],['--no-progress-bar'],['--threads-num','3'],['--size','medium'],['--force-size'],['--size','original','--size','thumb'],
                ['--folder-structure','none'],['--xmp-sidecar'],['--live-photo-size','thumb'],['--temp-suffix','.downloading']]):
            net.calls.clear()
            flags=['-d',host,*mode,*selection,*options]
            want=expected(flags)
            p=subprocess.run([sys.argv[1],'-u','alice','--session',host+'/session','--allow-loopback',*flags],
                             capture_output=True,timeout=10,input=net.probes(),text=True)
            assert not any(path.startswith('/media?') for path,_,_ in net.calls)
            assert all(t not in p.stdout+p.stderr for t in (net.secret,net.second))
            assert {x.name:x.read_bytes() for x in root.iterdir()}==original
            results[(want,p.returncode)]+=1
            assert want==p.returncode==0
    assert results=={(0,0):120}
    print("PASS 120 dry-run and filename modes with parser statuses and no media writes")
