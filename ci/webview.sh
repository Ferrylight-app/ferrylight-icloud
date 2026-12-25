#!/usr/bin/env bash
# Build a disposable test-only Activity with a throwaway signing identity.
set -euo pipefail
export PATH="$ANDROID_HOME/build-tools/35.0.0:$PATH"
jar="$ANDROID_HOME/platforms/android-35/android.jar"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
here="$PWD"
mkdir -p "$tmp/classes" "$tmp/assets" "$tmp/lib/x86_64"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 \
  -out "$tmp/assets/loopback.pem" -keyout "$tmp/key" 2>/dev/null
out=target/x86_64-linux-android/release
rustc --edition 2021 --target x86_64-linux-android --crate-type cdylib -C opt-level=3 \
  -C linker="$CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER" -L "dependency=$out/deps" -L dependency=target/release/deps \
  --extern ferrylight_icloud="$out/libferrylight_icloud.rlib" tests/webview/session.rs -o "$tmp/lib/x86_64/libsession.so"
cp tests/webview/index.html "$tmp/assets/"
python3 -c 'import json; print(json.dumps(json.load(open("fixtures/pages.json"))[1]["input"]))' |
  adb shell -T /data/local/tmp/projection > "$tmp/assets/projection.json"
javac --release 11 -classpath "$jar" -d "$tmp/classes" tests/webview/*.java
aapt2 link -I "$jar" --manifest tests/webview/AndroidManifest.xml -A "$tmp/assets" -o "$tmp/base.apk"
cd "$tmp"
d8 --min-api 26 --lib "$jar" --output . classes/test/projection/*.class
zip -q base.apk classes.dex lib/x86_64/libsession.so
zipalign 4 base.apk aligned.apk
export FIXTURE_PASS
FIXTURE_PASS=$(openssl rand -hex 20)
keytool -genkeypair -keystore probe.jks -alias probe -keyalg RSA -validity 1 -dname CN=Probe -storepass:env FIXTURE_PASS
apksigner sign --ks probe.jks --ks-pass env:FIXTURE_PASS aligned.apk
adb install aligned.apk
python3 -B "$here/tests/android_sessions.py" assets/loopback.pem key
for phase in CACHE_READY OFFLINE_OK; do
    offline=false
    if [[ "$phase" == OFFLINE_OK ]]; then offline=true; fi
    adb shell am force-stop test.projection
    adb logcat -c
    adb shell am start -W -n test.projection/.Probe --ez offline "$offline"
    for _ in {1..60}; do
        result=$(adb logcat -d -s FixtureProbe:I)
        if [[ "$result" == *FAILED* || "$result" == *ERROR* ]]; then break; fi
        if [[ "$result" == *"$phase"* ]]; then break; fi
        sleep 1
    done
    if [[ "$result" != *"$phase"* || "$result" == *FAILED* || "$result" == *ERROR* ]]; then
        adb logcat -d -s FixtureProbe:I AndroidRuntime:E
        exit 1
    fi
done
echo 'PASS WebView offline cache and CORS'
