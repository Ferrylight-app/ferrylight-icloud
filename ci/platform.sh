#!/usr/bin/env bash
# Standalone public fixtures only. No account, app project or production endpoints.
set -euo pipefail
cargo build --locked --bin ferrylight-page
npm install --prefix "$RUNNER_TEMP/browser" --no-save --ignore-scripts --no-audit playwright-core@1.55.0
NODE_PATH="$RUNNER_TEMP/browser/node_modules" CHROME=$(command -v google-chrome) node tests/browser.cjs target/debug/ferrylight-page
rustup target add --toolchain 1.91.1 x86_64-linux-android aarch64-linux-android
export PATH="$ANDROID_HOME/emulator:$ANDROID_HOME/platform-tools:$ANDROID_HOME/cmdline-tools/latest/bin:$PATH"
image='system-images;android-35;google_apis;x86_64'
ndk=27.3.13750724
sdkmanager --install "$image" "ndk;$ndk"
bin="$ANDROID_HOME/ndk/$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$bin/x86_64-linux-android26-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android26-clang"
cargo build --locked --release --bin ferrylight-page --target x86_64-linux-android --target aarch64-linux-android
echo no | avdmanager create avd --name test --package "$image" --force
if [[ ! -w /dev/kvm ]]; then sudo setfacl -m "u:$(id -un):rw" /dev/kvm; fi
emulator @test -no-window -no-snapshot -no-boot-anim -no-audio -gpu swiftshader_indirect > "$RUNNER_TEMP/emulator.log" 2>&1 &
trap 'if [[ $? != 0 ]]; then tail -40 "$RUNNER_TEMP/emulator.log"; fi; timeout 10 adb emu kill || true' EXIT
timeout 240 adb wait-for-device
timeout 300 bash -c 'until adb shell getprop sys.boot_completed | grep -q 1; do sleep 3; done'
adb push target/x86_64-linux-android/release/ferrylight-page /data/local/tmp/projection
adb shell chmod 700 /data/local/tmp/projection
python3 - <<'PY'
import json, subprocess
for case in json.load(open("fixtures/pages.json")) + [dict(input=None, expected={"error":"invalid"})]:
    result = subprocess.run(["adb","shell","-T","/data/local/tmp/projection"],timeout=20,
                            input=json.dumps(case["input"]),text=True,capture_output=True)
    assert result.returncode == int("error" in case["expected"])
    assert json.loads(result.stdout) == case["expected"]
print("PASS Android projection and invalid input")
PY
bash ci/webview.sh
