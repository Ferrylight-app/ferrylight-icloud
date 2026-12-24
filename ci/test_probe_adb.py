"""Run the actual phase driver against a disposable adb executable."""
import json
from android_delivery import JNA, LOGIN_STATES, PHASES, TRACES, sha
from pathlib import Path
import subprocess
import tempfile
import unittest

FAKE = r'''#!/bin/bash
set -eu
n=$(grep -cx start trace || true)
case "$*" in
    get-state) op=ready; value=device ;;
    'shell am force-stop '*) op=stop; value= ;;
    'shell -T pidof '*STOPPED) op=absent; value=STOPPED ;;
    'shell -T pidof '*) op=pid; value=$((100+n)) ;;
    'logcat -c') op=clear; value= ;;
    'logcat '*AarResult:I) op=report; value=$'part0=abc\nend' ;;
    'logcat '*--pid=*) op=poll; value=OK; [[ "$*" == *"--pid=$((100+n)) "* ]] || exit 99 ;;
    'logcat '*) op=before; value= ;;
    'shell am start '*) op=start; value=$'Status: ok\nLaunchState: COLD' ;;
    'shell -T content write --uri '*) op=write; value=; cmp - "${6##*/}" >/dev/null ;;
    'shell -T content read --uri '*/verify-*) op=verify; value=VERIFIED ;;
    'shell -T content read --uri '*/received.bin) op=media; value= ;;
    'shell -T content read --uri '*) op=file; value= ;;
    *) exit 98 ;;
esac
echo "$op" >> trace
if [[ $op == "$AT" && $n == "$WHEN" ]]; then
    case "$FAULT" in
        1|41) echo "device offline private" >&2; exit "$FAULT" ;;
        empty) exit 0 ;;
        provider) echo "provider private"; exit 0 ;;
        corrupt) printf X; tail -c +2 peer-received.bin; exit 0 ;;
        truncated) head -c 10 "peer-${6##*/}"; exit 0 ;;
        badstatus) echo device; exit 1 ;;
        offline) value=offline ;;
        stale) value=OK ;;
        duplicate) value=$'OK\nOK' ;;
        failed) value=$'OK\nFAILED private' ;;
        stderr) echo private >&2 ;;
        hang) trap '' TERM; exec sleep 60 ;;
    esac
fi
if [[ $op == absent && ( -z "$AT" || $FAULT == live || $FAULT == ambiguous ) ]]; then
    pidof() {
        case "$FAULT" in
            live) echo 123; return 0 ;;
            ambiguous) echo 123; return 1 ;;
            *) return 1 ;;
        esac
    }
    export -f pidof
    exec bash -c "$3"
fi
if [[ $op == file || $op == media ]]; then exec cat "peer-${6##*/}"; fi
if [[ $op == verify ]]; then printf %s "$value"; exit 0; fi
if [[ -n "$value" ]]; then echo "$value"; fi
'''


class ProbeAdb(unittest.TestCase):
    def drive(self, mode, at="", fault="", when=None):
        if when is None:
            when = int(at in ("poll", "pid", "file", "report"))
        script = Path("ci/probe_adb.py").resolve()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            media = bytes(range(256))*538 + bytes(range(229))
            self.assertEqual(len(media), 137957)
            fixture = dict(nonce="a"*32, digest=sha(media))
            (root/"assets").mkdir()
            (root/"assets/build.json").write_text(json.dumps(dict(aar="b"*64, x86_64="c"*64)))
            (root/"local.json").write_text(json.dumps(fixture))
            (root/"peer.pem").write_bytes(b"synthetic")
            (root/"new.jpg").write_bytes(b"image")
            (root/"probe.apk").write_bytes(b"apk")
            (root/"peer-received.bin").write_bytes(media)
            for i, phase in enumerate(PHASES):
                row = dict(nonce=fixture["nonce"], phase=phase, pid=i+101, loginStates=LOGIN_STATES[i],
                           trace=TRACES[i].split(), keystore=i!=2, native="c"*64, jna=JNA, apk=sha(b"apk"),
                           aar="b"*64, media=sha(media) if i==2 else "", source=sha(b"image"), received=int(i>0))
                if at == "file" and when == i+1 and fault in row:
                    row[fault] = {"pid": 888, "received": True, "phase": PHASES[(i+1)%3]}.get(fault, "private")
                raw = json.dumps(row)
                if at == "file" and when == i+1 and fault == "dupkey":
                    raw = '{"pid":888,' + raw[1:]
                (root/("peer-"+phase+".json")).write_text(raw)
            adb = root/"adb"
            adb.write_text(FAKE)
            adb.chmod(0o700)
            trace = root/"trace"
            trace.touch()
            env = dict(PATH=f"{work}:/usr/bin:/bin", HOME=work, AT=at, FAULT=fault, WHEN=str(when))
            result = subprocess.run(["python3", "-B", script, mode, "."], cwd=root,
                                    env=env, capture_output=True, timeout=16)
            calls = trace.read_text().splitlines()
            self.assertNotIn(b"private", result.stderr + result.stdout)
            self.assertEqual(result.stdout, b"")
            if at:
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls[-1], at)
                self.assertEqual(calls.count(at), when if at == "file" else 1)
                if at == "file":
                    self.assertFalse((root/(PHASES[when-1]+".json")).exists())
                    self.assertFalse((root/(PHASES[when-1]+".pid")).exists())
                self.assertFalse((root/"received.bin").exists())
                self.assertEqual(calls.count("start"), when if at != "start" else 1)
                if fault == "hang":
                    self.assertIn(b"ADB timeout", result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                if mode == "prepare":
                    self.assertEqual(calls, ["write", "verify"]*3)
                elif mode == "offline":
                    self.assertEqual(calls.count("start"), 1)
                    self.assertEqual((root/"aar-log").read_bytes(), b"part0=abc\nend\n")
                else:
                    self.assertEqual(calls.count("start"), 3)
                    self.assertEqual(calls.count("ready"), 7)
                    for i, phase in enumerate(("initial", "reopened", "resumed")):
                        self.assertEqual((root/(phase+".pid")).read_text(), f"{101+i}\n")
                        self.assertEqual((root/(phase+".json")).read_bytes(), (root/("peer-"+phase+".json")).read_bytes())
                    self.assertEqual((root/"received.bin").read_bytes(), media)

    def test_both_consumers(self):
        for mode in ("offline", "bridge"):
            self.drive(mode)
            for fault in ("1", "41", "empty", "live", "ambiguous", "stderr"):
                with self.subTest(mode=mode, fault=fault):
                    self.drive(mode, "absent", fault)
            for at, fault in (("ready", "1"), ("ready", "empty"), ("ready", "badstatus"), ("ready", "offline"),
                              ("stop", "41"), ("clear", "1"),
                              ("before", "stale"), ("start", "1"), ("start", "empty"), ("pid", "empty"),
                              ("poll", "duplicate"), ("poll", "failed"), ("poll", "41"),
                              ("report" if mode == "offline" else "file", "1")):
                with self.subTest(mode=mode, at=at, fault=fault):
                    self.drive(mode, at, fault)

    def test_provider(self):
        self.drive("prepare")
        for op in ("write", "verify"):
            for fault in ("provider", "stderr", "41"):
                self.drive("prepare", op, fault)
        self.drive("prepare", "verify", "empty")
        for phase in (1, 2, 3):
            for fault in ("provider", "stderr", "truncated", "phase", "pid", "dupkey", "nonce", "received", "trace", "media", "native", "apk"):
                with self.subTest(phase=phase, fault=fault):
                    self.drive("bridge", "file", fault, phase)
        for fault in ("provider", "stderr", "truncated", "corrupt"):
            self.drive("bridge", "media", fault, 3)

    def test_hung_pid_probe(self):
        self.drive("bridge", "absent", "hang")


if __name__ == "__main__":
    unittest.main()
