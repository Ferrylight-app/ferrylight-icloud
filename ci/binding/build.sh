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
jar="$ANDROID_HOME/platforms/android-35/android.jar"
libcp="$jar:$j/kotlin-stdlib.jar:$j/jna.jar"
# Compile the library once. The sample app must resolve it through the AAR.
java -Xmx1g -cp "$j/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect \
    -cp "$libcp" -module-name ferrylight_icloud "$out/generated" clients/android/CloudClient.kt -d "$out/classes.jar"
mkdir -p "$out/java"
javac --release 11 -cp "$jar" -d "$out/java" tests/offline/Check.java
jar cf "$out/timing.jar" -C "$out/java" .
consumer() {
    java -Xmx1g -cp "$j/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect \
        -cp "$jar:$j/kotlin-stdlib.jar:$1:$2:$out/timing.jar" ci/binding/{Projection,Android}.kt -d "$out/android.jar"
}
if [[ $1 == scan ]]; then
    javac --release 11 -cp "$jar" -d "$out/java" tests/webview/*.java
    consumer "$j/jna.jar" "$out/classes.jar"
    exit 0
fi
test "$1" = android
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.boot.qemu | tr -d '\r')" = 1
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS"
export PATH="$ANDROID_HOME/build-tools/35.0.0:$PATH"
native=(cargo build "${opts[@]}" --release --lib --target x86_64-linux-android --target aarch64-linux-android)
"${native[@]}"
python3 -B ci/binding/aar.py pack "$out" release
python3 -B ci/binding/test_aar.py
mkdir -p "$out/assets"
cp fixtures/pages.json "$out/assets/"
export SIGN_PASS
SIGN_PASS=$(openssl rand -hex 20)
keytool -genkeypair -keystore "$out/test.jks" -alias bridge -keyalg RSA -validity 1 -dname CN=Bridge -storepass:env SIGN_PASS
# No network permission for the shipping library smoke test.
kit="$PWD/target/aar-kit"
mkdir "$kit"
cp clients/android/PHONE.md tests/offline/budget.py "$kit/"
cp ci/binding/check_phone.py "$kit/"
python3 -B ci/binding/check_phone.py prepare target/android/ferrylight-icloud.aar "$out/assets/build.json" "$EXPECTED_SHA"
cp ci/binding/Release.xml "$out/AndroidManifest.xml"
install_consumer() {
    rm -f "$out"/{check.apk,classes.dex,aligned.apk,probe.apk,probe.apk.idsig}
    aapt2 link -I "$jar" --manifest "$2" -A "$out/assets" -o "$out/check.apk"
    python3 -B ci/binding/aar.py consumer "$out" "$1"
    consumer "$out/jna-android.jar" "$out/consumer-api.jar"
    (
        cd "$out"
        d8 --min-api 26 --lib "$jar" --output . android.jar timing.jar consumer-api.jar jna-android.jar jvm/kotlin-stdlib.jar
        zip -q check.apk classes.dex
        zipalign -P 16 4 check.apk aligned.apk
        apksigner sign --ks test.jks --ks-pass env:SIGN_PASS --out probe.apk aligned.apk
        adb install -t probe.apk
    )
}
launch() {
    local package=${2:-probe.bridge}
    adb shell am force-stop "$package"
    adb logcat -c
    if adb shell pidof "$package" | grep -q '[0-9]'; then exit 1; fi
    adb shell am start -W -n "$package/probe.BridgeActivity" --ez again "$1" --ez capture true --ez last "${3:-false}"
    for _ in {1..150}; do
        result=$(adb logcat -d -v raw -s ProjectionProbe:I)
        if grep -qx 'OK' <<<"$result"; then return 0; fi
        if grep -q '^FAILED' <<<"$result"; then echo "$result"; exit 1; fi
        sleep 1
    done
    exit 1
}
install_consumer release "$out/AndroidManifest.xml"
launch false app.ferrylight.aarcheck
mkdir target/aar-emulator
adb logcat -d -v raw -s AarResult:I > "$out/aar-log"
python3 -B - "$out/aar-log" <<'PYTHON'
import base64,gzip,sys
from pathlib import Path
lines=Path(sys.argv[1]).read_text().splitlines()
parts=[s for s in lines if s.startswith("part")]
assert lines[-1]=="end" and parts and all(s.startswith(f"part{i}=") for i,s in enumerate(parts))
blob=base64.b64decode("".join(s.split("=",1)[1] for s in parts),validate=True)
Path("target/aar-emulator/report.json").write_bytes(gzip.decompress(blob))
PYTHON
adb uninstall app.ferrylight.aarcheck
cp "$out/probe.apk" "$kit/check.apk"
apksigner verify "$kit/check.apk"
permissions=$(aapt2 dump permissions "$kit/check.apk")
if grep -q 'uses-permission' <<<"$permissions"; then exit 1; fi
cp target/android/ferrylight-icloud.aar "$kit/"
printf '%s\n' "$EXPECTED_SHA" > "$kit/REVISION"
python3 -B "$kit/check_phone.py" verify "$kit" target/aar-emulator/report.json "$EXPECTED_SHA" x86_64
(cd "$kit"; sha256sum check.apk ferrylight-icloud.aar REVISION PHONE.md check_phone.py budget.py > SHA256SUMS)

echo 'PASS Isolated Android consumer of release AAR without network permission'
export FL_SRP_WHEELS="$out/testdeps"
python3 -m pip download --only-binary=:all: --require-hashes --no-deps -r tests/direct.lock -d "$FL_SRP_WHEELS"
rm -f "$out/port" "$out/done"
python3 -B tests/direct.py --emulator "$out/assets" &
peer=$!
trap 'kill "$peer" 2>/dev/null || true' EXIT
for _ in {1..30}; do test -s "$out/port" && break; sleep 1; done
test -s "$out/port"
port=$(cat "$out/port")
(cd "$out"; sha256sum local.json peer.pem new.jpg > assets/inputs.sha256)
install_consumer release ci/binding/AndroidManifest.xml
# Private ephemeral inputs, never linked into either package.
provider=content://probe.bridge.evidence
for input in local.json peer.pem new.jpg; do
    adb shell -T content write --uri "$provider/$input" < "$out/$input"
done
unset SIGN_PASS
rm "$out/test.jks"
adb reverse "tcp:$port" "tcp:$port"
for phase in initial reopened resumed; do
    case "$phase" in
        initial) launch false ;;
        reopened) launch true ;;
        resumed) launch true probe.bridge true ;;
    esac
    adb shell pidof probe.bridge | tr -d '\r' > "$out/$phase.pid"
    adb exec-out content read --uri "$provider/$phase.json" > "$out/$phase.json"
done
adb exec-out content read --uri "$provider/received.bin" > "$out/received.bin"
adb reverse --remove "tcp:$port"
touch "$out/done"
wait "$peer"
adb shell am force-stop probe.bridge
adb uninstall probe.bridge
python3 -B ci/android_delivery.py "$out" target/android/ferrylight-icloud.aar target/platform/android-cloud.json
trap - EXIT
echo "PASS Android direct HTTPS and Keystore restart with UniFFI"
echo 'PASS Android Kotlin and direct UniFFI on x86_64 with default-off and fallback'
