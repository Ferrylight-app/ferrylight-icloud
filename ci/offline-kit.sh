#!/usr/bin/env bash
# Build the exact universal artifact exercised by the isolated emulator.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
kit="$PWD/target/device-kit"
mkdir -p "$kit" "$tmp/classes" "$tmp/assets"
export PATH="$ANDROID_HOME/build-tools/35.0.0:$PATH"
jar="$ANDROID_HOME/platforms/android-35/android.jar"
git rev-parse HEAD > "$kit/REVISION"
cp "$kit/REVISION" "$tmp/assets/"
cp tests/offline/{README.md,budget.py} "$kit/"
python3 -B tests/offline/test_budget.py
python3 -B ci/test_offline_report.py
export PYTHONPATH="$PWD/ci"
mkdir "$tmp/base"
git archive 781d0d9e6de5c9c14fc67b740839247524f35e2a | tar -x -C "$tmp/base"
cargo build --manifest-path "$tmp/base/Cargo.toml" --locked --release --lib --target x86_64-linux-android --target aarch64-linux-android
for arch in aarch64 x86_64; do
    abi=arm64-v8a
    linker=$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER
    if [[ $arch == x86_64 ]]; then abi=x86_64; linker=$CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER; fi
    out="target/$arch-linux-android/release"
    json=("$out"/deps/libserde_json-*.rlib)
    test "${#json[@]}" = 1
    mkdir -p "$tmp/lib/$abi"
    for side in base current; do
        library="$out"
        extra=()
        if [[ $side == base ]]; then
            library="$tmp/base/$out"
            extra=(--cfg baseline)
        fi
        rustc --edition 2021 --target "$arch-linux-android" --crate-type cdylib -C opt-level=3 -C strip=symbols \
          -C linker="$linker" -C link-arg=-Wl,-z,max-page-size=16384 -L "dependency=$library/deps" \
          -L dependency="$(dirname "$(dirname "$library")")/release/deps" "${extra[@]}" \
          --extern ferrylight_icloud="$library/libferrylight_icloud.rlib" tests/offline/timing.rs -o "$tmp/lib/$abi/libtimer_$side.so"
    done
    rustc --edition 2021 --target "$arch-linux-android" --crate-type cdylib -C opt-level=s -C strip=symbols \
      -C linker="$linker" -C link-arg=-Wl,-z,max-page-size=16384 -L "dependency=$out/deps" -L dependency=target/release/deps \
      --extern ferrylight_icloud="$out/libferrylight_icloud.rlib" --extern serde_json="${json[0]}" \
      tests/offline/probe.rs -o "$tmp/lib/$abi/liboffline.so"
done
javac --release 11 -classpath "$jar" -d "$tmp/classes" tests/offline/Check.java
aapt2 link -I "$jar" --manifest tests/offline/AndroidManifest.xml -A "$tmp/assets" -o "$tmp/base.apk"
cd "$tmp"
d8 --min-api 26 --lib "$jar" --output . classes/org/ferrylight/lab/offline/*.class
zip -q base.apk classes.dex lib/*/*.so
zipalign -P 16 4 base.apk aligned.apk
export SIGN_PASS
SIGN_PASS=$(openssl rand -hex 20)
keytool -genkeypair -keystore test.jks -alias offline -keyalg RSA -validity 365 -dname CN=Offline -storepass:env SIGN_PASS
apk="$kit/Ferrylight-Offline-Check.apk"
apksigner sign --ks test.jks --ks-pass env:SIGN_PASS --out "$apk" aligned.apk
unset SIGN_PASS
rm -f "$apk.idsig"
apksigner verify --print-certs "$apk" > "$kit/CERTIFICATE.txt"
aapt2 dump badging "$apk" > badging
grep -Fq "package: name='org.ferrylight.lab.offline'" badging
if grep -q '^uses-permission' badging; then exit 1; fi
cd "$kit"
sha256sum Ferrylight-Offline-Check.apk budget.py README.md REVISION CERTIFICATE.txt > SHA256SUMS
sha256sum -c SHA256SUMS
cat SHA256SUMS
# Install only in this CI workflow's dedicated x86_64 emulator.
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.boot.qemu | tr -d '\r')" = 1
test "$(adb shell getprop ro.product.cpu.abi | tr -d '\r')" = x86_64
adb install "$apk"
python3 -B - <<'PY'
import base64,gzip,hashlib,json,subprocess,time,budget
import offline_report,secrets
from pathlib import Path
out=[]
pids=set()
for phase in ('initial','reopened'):
    def adb(*args):
        return subprocess.check_output(['adb',*args],text=True,timeout=25)
    adb('shell','am','force-stop','org.ferrylight.lab.offline')
    adb('logcat','-c')
    launch=secrets.token_hex(16)
    adb('shell','am','start','-W','-n','org.ferrylight.lab.offline/.Check','--es','launch',launch,*(['--ez','timing','true'] if phase=='reopened' else ['--ez','recreate','true']))
    # logcat -c alone cannot identify the launch which wrote a record.
    pid=adb('shell','pidof','org.ferrylight.lab.offline').strip()
    assert pid.isdecimal() and pid not in pids, (phase,"expected one fresh process")
    def records(tag):
        return adb('logcat','-b','main','--pid='+pid,'-d','-v','raw','-s',tag+':I')
    for _ in range(30):
        if phase=='initial' and 'ready' not in records('OfflineRecreated').splitlines():
            time.sleep(.5)
            continue
        log=records('OfflineCheck')
        rows=[s for s in log.splitlines() if s.startswith('{')]
        if rows: break
        time.sleep(.5)
    else: raise ValueError(phase+" missing recreation or report")
    out.append(offline_report.check(rows,pid,pids,phase,Path("REVISION").read_text().strip(),launch))
report=dict(environment="emulator",apk=hashlib.sha256(Path('Ferrylight-Offline-Check.apk').read_bytes()).hexdigest(),results=out)
Path('../emulator.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
for _ in range(120):
    lines=records("OfflineTiming").splitlines()
    if "end" in lines: break
    time.sleep(.5)
assert lines[-1]=="end"
parts=[line for line in lines if line.startswith("part")]
assert all(line.startswith(f"part{i}=") for i,line in enumerate(parts))
blob=base64.b64decode("".join(line.split("=",1)[1] for line in parts),validate=True)
raw=gzip.decompress(blob)
data=json.loads(raw,object_pairs_hook=budget.unique)
out=budget.audit(data,Path("REVISION").read_text().strip(),"x86_64")
Path("../platform/device.json").write_bytes(raw)
print("Emulator diagnostic only",out["status"])
PY
echo 'PASS offline universal APK on x86_64 emulator, cold and reopened'
