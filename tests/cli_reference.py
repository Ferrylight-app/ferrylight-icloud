"""Invoke the pinned parser with the upstream engine replaced before entry."""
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
    from network import run
    with run() as host:
        count = 0
        for flags in [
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
                                     "--allow-loopback", *flags], capture_output=True, timeout=5)
            assert result.returncode == code, (flags, code, result.returncode)
            count += 1
        print(f"PASS {count} CLI statuses against icloudpd parser with engine stubbed")
