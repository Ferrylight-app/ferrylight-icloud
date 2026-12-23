#!/usr/bin/env bash
# Build a disposable test-only Activity with a throwaway signing identity.
set -euo pipefail
sdkmanager --install 'platforms;android-35' 'build-tools;35.0.0'
export PATH="$ANDROID_HOME/build-tools/35.0.0:$PATH"
jar="$ANDROID_HOME/platforms/android-35/android.jar"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/classes" "$tmp/assets"
cp tests/webview/index.html "$tmp/assets/"
python3 -c 'import json; print(json.dumps(json.load(open("fixtures/pages.json"))[1]["input"]))' |
  adb shell -T /data/local/tmp/projection > "$tmp/assets/projection.json"
javac --release 11 -classpath "$jar" -d "$tmp/classes" tests/webview/Probe.java
aapt2 link -I "$jar" --manifest tests/webview/AndroidManifest.xml -A "$tmp/assets" -o "$tmp/base.apk"
cd "$tmp"
d8 --min-api 26 --lib "$jar" --output . classes/test/projection/*.class
zip -q base.apk classes.dex
zipalign 4 base.apk aligned.apk
export FIXTURE_PASS
FIXTURE_PASS=$(openssl rand -hex 20)
keytool -genkeypair -keystore probe.jks -alias probe -keyalg RSA -validity 1 -dname CN=Probe -storepass:env FIXTURE_PASS
apksigner sign --ks probe.jks --ks-pass env:FIXTURE_PASS aligned.apk
adb install aligned.apk
adb logcat -c
adb shell am start -W -n test.projection/.Probe
for _ in {1..60}; do
    result=$(adb logcat -d -s FixtureProbe:I)
    if [[ "$result" == *OFFLINE_OK* ]]; then
        echo 'PASS WebView offline cache and CORS'
        exit 0
    fi
    if [[ "$result" == *FAILED* || "$result" == *ERROR* ]]; then break; fi
    sleep 1
done
adb logcat -d -s FixtureProbe:I AndroidRuntime:E
exit 1
