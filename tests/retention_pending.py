"""Fresh Direct commands against a peer that drops a write response before applying it."""
import os
from pathlib import Path
import subprocess
import tempfile

from policy_direct import Approvals, Library
from policy_pairs import MEDIA, DATE, listing, flags, digest


def check(exe, ca, server, profile, root, start, trace, confidential, owner, move_service):
    assert os.environ["FERRYLIGHT_TEST_VAULT"] == "disposable"
    assert server.server_address[0] == "127.0.0.1"
    server.approvals = Approvals()
    endpoint = ["direct", "--local-ca", str(ca), "--port", str(server.server_port)]
    for name, applied in (("delete-list", False), ("keep-icloud-recent-days", False),
                          ("delete-list", True), ("keep-icloud-recent-days", True)):
        with tempfile.TemporaryDirectory(dir=root) as work:
            folder = Path(work)
            server.pair = lib = Library(name, owner)

            def call(argv, mode, expected):
                import json
                start(mode)
                p = subprocess.run(argv, cwd=folder, env=dict(os.environ, PATH="/nonexistent"),
                                   stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
                confidential(p.stdout + p.stderr)
                assert p.returncode == expected and not p.stderr
                return json.loads(p.stdout)

            for key, data in MEDIA.items():
                call([exe, *endpoint, profile, "download", "PrimarySync", lib.ids[key][1],
                      key + ".JPG", digest(data)], "policy-pair", 0)
            (folder/"list").write_text(listing(name))
            base = [exe.with_name("ferrylight-download"), *endpoint, "-u", profile, "-d", work]
            age = [*flags("keep-icloud-recent-days"), "--as-of", str(DATE + 3*86400)]
            batch = flags("delete-list")
            selected, alternate = (batch, age) if name == "delete-list" else (age, batch)
            plan = call([*base, *selected, "--dry-run"], "policy-pair", 0)
            assert plan["stage"] == "planned" and not lib.attempts
            commit = [*base, *selected, "--confirm-write", plan["confirmation"]]
            lost = call(commit, "policy-pair-lost" if applied else "policy-pair-lost-active", 1)
            assert lost["stage"] == "inspect" and lost["completed"] == 0
            assert lib.attempts == ["asset"] and lib.writes == (["asset"] if applied else [])
            reconcile = [exe, *endpoint, profile, "reconcile-retention", "PrimarySync",
                         *lib.ids["asset"], "asset.JPG"]
            for argv in (commit, [*base, *batch, "--dry-run"], [*base, *age, "--dry-run"]):
                # The full list still names a trashed object. An age scan after
                # application must select only the untouched second original.
                remainder = applied and "--dry-run" in argv and "--keep-icloud-recent-days" in argv
                result = call(argv, "policy-pair", 0 if remainder else 1)
                ops = [op for _, op, _ in trace()]
                assert "modify" not in ops and result["ok"] == remainder
                if remainder:
                    assert result["stage"] == "planned" and result["confirmation"] != plan["confirmation"]
                    assert ops.count("second") == 1 and "asset" not in ops
            if not applied:
                call(reconcile, "policy-pair", 1)
                move_service()
                original = folder
                try:
                    call(commit, "policy-pair", 1)
                    folder = original/"moved"
                    folder.mkdir(mode=0o700)
                    (folder/"list").write_text(listing(name))
                    for key, data in MEDIA.items():
                        call([exe, *endpoint, profile, "download", "PrimarySync", lib.ids[key][1],
                              key + ".JPG", digest(data)], "policy-pair", 0)
                    moved = [*base[:-1], str(folder)]
                    for options in (selected, alternate):
                        call([*moved, *options, "--dry-run"], "policy-pair", 1)
                    call(reconcile, "policy-pair", 1)
                finally:
                    folder = original
                    move_service()
                call([*base, *selected, "--dry-run"], "policy-pair", 1)
            else:
                call(reconcile, "policy-pair-not-trash", 1)
                call(reconcile, "policy-pair-cut", 1)
                assert call(reconcile, "policy-pair", 0)["stage"] == "reconciled"
                assert not any(op == "modify" for _, op, _ in trace())
                call(reconcile, "policy-pair", 1)
            assert lib.attempts == ["asset"] and lib.writes == (["asset"] if applied else [])
            assert all((folder/(k+".JPG")).read_bytes() == v for k,v in MEDIA.items())
