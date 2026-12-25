"""One cold start per phase. Only a successful, empty log poll may be repeated."""
from pathlib import Path
import json
from android_delivery import PHASES, sha, validate_phase
import re
import subprocess
import sys
import time

BRIDGE = "probe.bridge"
OFFLINE = "app.ferrylight.aarcheck"
PROVIDER = "content://probe.bridge.evidence/"


def require(condition, label):
    if not condition:
        raise SystemExit("ADB " + label)


def call(deadline, label, *args, limit=10, payload=None):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "phase deadline")
    try:
        result = subprocess.run(["adb", *args], input=payload, stdin=subprocess.DEVNULL if payload is None else None,
                                capture_output=True, timeout=min(remaining, limit))
    except subprocess.TimeoutExpired:
        raise SystemExit("ADB timeout " + label) from None
    except OSError:
        raise SystemExit("ADB unavailable " + label) from None
    require(result.returncode == 0 and not result.stderr, "failed " + label)
    require(time.monotonic() < deadline, "phase deadline")
    return result.stdout


def ready(deadline):
    require(call(deadline, "transport", "get-state", limit=5) == b"device\n", "transport unavailable")


def pid(deadline, package):
    value = call(deadline, "pid", "shell", "-T", "pidof", package)
    require(re.fullmatch(rb"[1-9][0-9]{0,9}\n", value) and int(value) < 2**31, "invalid pid")
    return value.strip().decode("ascii")


def logs(deadline, tag, process=None):
    select = ["--pid=" + process] if process else []
    data = call(deadline, "log read", "logcat", "-b", "main", "-d", "-v", "raw", *select, "-s", tag + ":I")
    return [line for line in data.splitlines() if line != b"--------- beginning of main"]


def launch(phase, seen):
    # Allow a slow cold start and up to 150 s of polling, bounded together
    # with transport checks and evidence reads by one monotonic phase budget.
    deadline = time.monotonic() + 210
    package = OFFLINE if phase == "offline" else BRIDGE
    print("ADB", phase, file=sys.stderr, flush=True)
    ready(deadline)
    require(not call(deadline, "force-stop", "shell", "am", "force-stop", package), "unexpected stop output")
    # Only the remote shell can certify a quiet pidof exit 1. An adb exit 1
    # or empty transport response must never be treated as absence.
    check = ('pidof ' + package + ' 2>&1; rc=$?; '
             '[ "$rc" = 1 ] && echo STOPPED')
    require(call(deadline, "stopped", "shell", "-T", check) == b"STOPPED\n", "ambiguous stop")
    require(not call(deadline, "log clear", "logcat", "-c"), "unexpected clear output")
    require(not logs(deadline, "ProjectionProbe"), "stale log")
    started = call(deadline, "start", "shell", "am", "start", "-W", "-n", package + "/probe.BridgeActivity",
                   "--ez", "again", str(phase in ("reopened", "resumed")).lower(), "--ez", "capture", "true",
                   "--ez", "last", str(phase == "resumed").lower(), limit=45)
    lines = started.splitlines()
    require([line for line in lines if line.startswith(b"Status:")] == [b"Status: ok"]
            and [line for line in lines if line.startswith(b"LaunchState:")] == [b"LaunchState: COLD"], "invalid start")
    process = pid(deadline, package)
    require(process not in seen, "reused pid")
    seen.add(process)
    until = min(deadline, time.monotonic() + 150)
    while True:
        entries = logs(until, "ProjectionProbe", process)
        if entries:
            require(entries == [b"OK"], "invalid probe result")
            break
        time.sleep(min(1, max(0, until - time.monotonic())))
    ready(deadline)
    require(pid(deadline, package) == process, "pid changed")
    return deadline, process


def read_file(deadline, name):
    data = call(deadline, "evidence", "shell", "-T", "content", "read", "--uri", PROVIDER + name, limit=20)
    require(data, "empty evidence")
    return data


def prepare(out):
    deadline = time.monotonic() + 105
    for name in ("local.json", "peer.pem", "new.jpg"):
        data = (out/name).read_bytes()
        reply = call(deadline, "input write", "shell", "-T", "content", "write", "--uri",
                     PROVIDER + name, limit=15, payload=data)
        require(not reply, "unexpected write output")
        require(read_file(deadline, "verify-" + name) == b"VERIFIED", "input verification")


def decode(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate key")
        return obj
    return json.loads(data.decode("utf8"), object_pairs_hook=unique)


def collect(mode, out):
    seen = set()
    if mode == "offline":
        deadline, process = launch(mode, seen)
        lines = logs(deadline, "AarResult", process)
        require(lines and lines[-1] == b"end", "missing report")
        (out/"aar-log").write_bytes(b"\n".join(lines) + b"\n")
        return
    if mode == "prepare":
        return prepare(out)
    require(mode == "bridge", "invalid mode")
    fixture = decode((out/"local.json").read_bytes())
    build = decode((out/"assets/build.json").read_bytes())
    apk = sha((out/"probe.apk").read_bytes())
    source = sha((out/"new.jpg").read_bytes())
    require(re.fullmatch("[0-9a-f]{32}", fixture["nonce"]), "invalid nonce")
    for digest in (fixture["digest"], build["aar"], build["x86_64"]):
        require(re.fullmatch("[0-9a-f]{64}", digest), "invalid digest")
    for phase in PHASES:
        deadline, process = launch(phase, seen)
        name = phase + ".json"
        data = read_file(deadline, name)
        validate_phase(decode(data), phase, int(process), fixture["nonce"], apk, build["aar"],
                       build["x86_64"], source, fixture["digest"])
        (out/name).write_bytes(data)
        (out/(phase + ".pid")).write_text(process + "\n")
    ready(deadline)
    data = read_file(deadline, "received.bin")
    require(len(data) == 137957 and sha(data) == fixture["digest"], "invalid media")
    (out/"received.bin").write_bytes(data)


if __name__ == "__main__":
    try:
        collect(sys.argv[1], Path(sys.argv[2]))
    except (ValueError, KeyError, TypeError, RecursionError, OSError):
        raise SystemExit("ADB invalid evidence") from None
