"""Noninteractive serial runs against two loopback profiles, including a real process stop."""
import json
from pathlib import Path
import subprocess
import sys
import time

import network as net


def exercise(binary, parser=None):
    with net.run() as host:
        root = Path(host)
        a, b = root / "a", root / "b"
        for directory in (a, b):
            directory.mkdir(mode=0o700)
        first, second = root / "session", root / "other"
        session = json.loads(first.read_text())
        second.write_text(json.dumps(dict(session, owner="bob")))
        second.chmod(0o600)
        shared = ["--recent", "1", "--size", "original", "--skip-videos"]
        alpha = ["-u", "ALICE", "-d", str(a)]
        beta = ["--username", "bob", "--directory", str(b), "--threads-num", "3"]
        args = [binary, "--allow-loopback", *shared, *alpha, "--session", first,
                *beta, "--session", second]
        one, two = "Bearer " + net.secret, "Bearer " + net.second

        def invoke(cmd, code):
            net.calls.clear()
            proc = subprocess.run(cmd, input=net.probes().encode(), capture_output=True, timeout=10)
            assert proc.returncode == code, (proc.returncode, code)
            assert all(key.encode() not in proc.stdout + proc.stderr for key in (net.secret, net.second))
            return proc.stdout.decode().splitlines()

        for invalid in [args + ["--recent", "bad"], args[:-1], args[:-1] + [first],
                        [str(a) if v == str(b) else v for v in args],
                        ["alice" if v == "bob" else v for v in args]]:
            assert not invoke(invalid, 2) and not net.calls
        for override in ([], ["--recent", "0"], ["--recent", "2"]):
            flags = [*override, "--only-print-filenames"]
            expected = [str(a / "asset.original"), str(b / "asset.original")]
            if parser:
                global_cfg, users = parser([*shared, *alpha, *beta, *flags])
                assert global_cfg.only_print_filenames and global_cfg.threads_num == 3
                assert [u.username for u in users] == ["alice", "bob"]
                assert all(u.skip_videos and [v.value for v in u.sizes] == ["original"] for u in users)
                expected = [str(Path(u.directory) / "asset.original") for u in users if u.recent]
            elif override == ["--recent", "0"]:
                expected.pop()
            assert invoke(args + flags, 0) == expected
            assert [v for _, v, _ in net.calls] == [one]*3 + [two]*3
            assert not any(a.iterdir()) and not any(b.iterdir())

        # A failed middle owner must neither stop the third profile nor
        # cause the successful transfers to be repeated on restart.
        c=root/"c"
        c.mkdir(mode=0o700)
        third=root/"third"
        third.write_text(json.dumps(dict(session,owner="carol")))
        third.chmod(0o600)
        triple=[*args,"-u","carol","-d",str(c),"--session",third]
        net.calls.clear()
        net.mode="middle_denied"
        result=subprocess.run(triple,input=net.probes().encode(),capture_output=True,timeout=20)
        assert (result.returncode,result.stdout,result.stderr)==(1,b"",b"Denied\n")
        three="Bearer "+net.third
        assert [v for _,v,_ in net.calls]==[one]*5+[two]+[three]*5
        assert (a/"asset.original").read_bytes()==(c/"asset.original").read_bytes()==net.blob
        assert not list(b.iterdir())
        net.mode="ok"
        assert not invoke(triple,0)
        assert [v for p,v,_ in net.calls if p.startswith("/media?")]==[two,two]
        assert all([p.read_bytes() for p in directory.iterdir()]==[net.blob] for directory in (a,b,c))
        # Isolate the subsequent two-owner failure using new destinations.
        a,b=root/"again-a",root/"again-b"
        for directory in (a,b):
            directory.mkdir(mode=0o700)
        alpha[-1]=str(a)
        beta[3]=str(b)
        args=[binary,"--allow-loopback",*shared,*alpha,"--session",first,*beta,"--session",second]
        net.mode = "second_unavailable"
        invoke(args, 1)
        assert (a / "asset.original").read_bytes() == net.blob
        assert not (b / "asset.original").exists()
        net.mode = "ok"
        invoke(args, 0)
        assert [v for p, v, _ in net.calls if p.startswith("/media?")] == [two, two]
        assert (b / "asset.original").read_bytes() == net.blob
        net.calls.clear()
        watch = net.launch(args + ["--watch-with-interval", "1"])
        try:
            end = time.monotonic() + 10
            while len(net.calls) < 12 and watch.poll() is None and time.monotonic() < end:
                time.sleep(.025)
            assert [v for _, v, _ in net.calls] == ([one]*3 + [two]*3)*2
            assert [p for p,_,_ in net.calls[6:] if p.startswith("/pages?")]==[
                "/pages?zone=PrimarySync&base=t1","/pages?zone=PrimarySync&base=t1&cursor=second"]*2
            watch.terminate()
            assert watch.communicate(timeout=5) == (b"", b"") and watch.returncode == 130
        finally:
            if watch.poll() is None:
                watch.kill()
                watch.wait()
        invoke(args, 0)
        assert len(net.calls) == 6 and all(not p.startswith("/media?") for p, _, _ in net.calls)
        assert not any("&base=" in p for p,_,_ in net.calls)
        assert all((d / "asset.original").read_bytes() == net.blob for d in (a, b))
        # Independent schedulers must not cancel each other or share a credential.
        workers = []
        net.calls.clear()
        try:
            for profile, flags in ((first, alpha), (second, beta)):
                workers.append(net.launch(
                    [binary, "--allow-loopback", "--session", profile, *flags, "--watch-with-interval", "1"]))
            def requests(token):
                return sum(value == token for _, value, _ in net.calls)
            end = time.monotonic() + 10
            while min(requests(one), requests(two)) < 3 and time.monotonic() < end:
                time.sleep(.025)
            assert min(requests(one), requests(two)) >= 3
            workers[0].terminate()
            assert workers[0].communicate(timeout=5) == (b"", b"") and workers[0].returncode == 130
            frozen, alive = requests(one), requests(two)
            end = time.monotonic() + 10
            while requests(two) < alive + 3 and time.monotonic() < end:
                time.sleep(.025)
            assert requests(two) >= alive + 3 and requests(one) == frozen
            workers[1].terminate()
            assert workers[1].communicate(timeout=5) == (b"", b"") and workers[1].returncode == 130
        finally:
            for worker in workers:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait()


if __name__ == "__main__":
    exercise(sys.argv[1])
    print("PASS serial account isolation, partial failure, watch stop and idempotent restart")
