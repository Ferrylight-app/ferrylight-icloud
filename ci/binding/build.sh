#!/usr/bin/env bash
set -euo pipefail
out="$PWD/target/binding"
j="$out/jvm"
python3 -B ci/binding/test_jars.py
bash ci/binding/jars.sh "$j"
export CARGO_TARGET_DIR="$PWD/target/bridge"
opts=(--locked --manifest-path ci/binding/Cargo.toml)
CARGO_PROFILE_DEV_DEBUG=0 cargo build "${opts[@]}" --features generator --bin generator
cargo build "${opts[@]}" --release --lib
cp "$CARGO_TARGET_DIR/release/libprojection_probe.so" "$out/"
"$CARGO_TARGET_DIR/debug/generator" generate --metadata-no-deps --library "$out/libprojection_probe.so" --language kotlin --out-dir "$out/generated" --no-format
compile() {
    java -Xmx1g -cp "$j/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect \
      ci/binding/Projection.kt "$out/generated" "$@"
}
cp="$j/kotlin-stdlib.jar:$j/jna.jar:$j/json.jar"
compile -cp "$cp" ci/binding/Host.kt -d "$out/host.jar"
for mode in verify missing; do
    lib="$out"
    if [[ $mode == missing ]]; then lib=/nonexistent; fi
    java -Xmx256m -Djna.library.path="$lib" -cp "$out/host.jar:$cp" probe.HostKt "$mode"
done
echo 'PASS JVM Kotlin and direct UniFFI, disabled bridge and missing library'
if [[ ${1:-host} == host ]]; then exit 0; fi
if [[ $1 == scan ]]; then
    jar="$ANDROID_HOME/platforms/android-35/android.jar"
    mkdir -p "$out/java"
    javac --release 11 -cp "$jar" -d "$out/java" tests/offline/*.java tests/webview/*.java
    compile -cp "$jar:$j/kotlin-stdlib.jar:$j/jna.jar" ci/binding/Android.kt -d "$out/android.jar"
    exit 0
fi
test "$1" = android
cargo build "${opts[@]}" --release --lib --target x86_64-linux-android --target aarch64-linux-android
export PATH="$ANDROID_HOME/build-tools/35.0.0:$PATH"
jar="$ANDROID_HOME/platforms/android-35/android.jar"
mkdir -p "$out/assets"
cp fixtures/pages.json "$out/assets/"
export FL_SRP_WHEELS="$out/testdeps"
python3 -m pip download --only-binary=:all: --require-hashes --no-deps -r tests/direct.lock -d "$FL_SRP_WHEELS"
rm -f "$out/port" "$out/done"
python3 -B tests/direct.py --emulator "$out/assets" &
peer=$!
trap 'kill "$peer" 2>/dev/null || true' EXIT
for _ in {1..30}; do test -s "$out/port" && break; sleep 1; done
test -s "$out/port"
aapt2 link -I "$jar" --manifest ci/binding/AndroidManifest.xml -A "$out/assets" -o "$out/check.apk"
cd "$out"
python3 - <<'PY'
import zipfile
from pathlib import Path
with zipfile.ZipFile("jvm/jna.aar") as aar, zipfile.ZipFile("check.apk","a") as apk:
    Path("jna-android.jar").write_bytes(aar.read("classes.jar"))
    for abi,arch in [("arm64-v8a","aarch64"),("x86_64","x86_64")]:
        apk.writestr(f"lib/{abi}/libjnidispatch.so",aar.read(f"jni/{abi}/libjnidispatch.so"))
        apk.write(f"../bridge/{arch}-linux-android/release/libprojection_probe.so",f"lib/{abi}/libprojection_probe.so")
PY
cd - >/dev/null
compile -cp "$jar:$j/kotlin-stdlib.jar:$out/jna-android.jar" ci/binding/Android.kt -d "$out/android.jar"
cd "$out"
d8 --min-api 26 --lib "$jar" --output . android.jar jna-android.jar jvm/kotlin-stdlib.jar
zip -q check.apk classes.dex
zipalign -P 16 4 check.apk aligned.apk
export SIGN_PASS
SIGN_PASS=$(openssl rand -hex 20)
keytool -genkeypair -keystore test.jks -alias bridge -keyalg RSA -validity 1 -dname CN=Bridge -storepass:env SIGN_PASS
apksigner sign --ks test.jks --ks-pass env:SIGN_PASS --out probe.apk aligned.apk
unset SIGN_PASS
rm test.jks
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.boot.qemu | tr -d '\r')" = 1
adb install probe.apk
port=$(cat port)
adb reverse "tcp:$port" "tcp:$port"
for again in false true; do
    adb shell am force-stop probe.bridge
    adb logcat -c
    adb shell am start -W -n probe.bridge/probe.BridgeActivity --ez again "$again"
    for _ in {1..90}; do
        result=$(adb logcat -d -v raw -s ProjectionProbe:I)
        if grep -qx 'OK' <<<"$result"; then break; fi
        if grep -q '^FAILED' <<<"$result"; then echo "$result"; exit 1; fi
        sleep 1
    done
    grep -qx 'OK' <<<"$result"
done
adb reverse --remove "tcp:$port"
touch done
wait "$peer"
echo "PASS Android direct HTTPS and Keystore restart with UniFFI"
trap - EXIT
echo 'PASS Android Kotlin and direct UniFFI on x86_64 with default-off and fallback'
