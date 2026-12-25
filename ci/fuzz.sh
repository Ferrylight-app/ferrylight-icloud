#!/usr/bin/env bash
# Instrument the public library only. The coverage driver is never linked into the shipped binaries.
set -euo pipefail
export CARGO_TARGET_DIR="$PWD/target/fuzz"
cargo rustc --locked --release --lib -- -Cpasses=sancov-module \
    -Cllvm-args=-sanitizer-coverage-level=3 -Cllvm-args=-sanitizer-coverage-trace-pc-guard
out="$CARGO_TARGET_DIR/release"
serde=("$out"/deps/libserde_json-*.rlib)
test "${#serde[@]}" = 1
rustc --edition 2021 -O ci/fuzz.rs --extern ferrylight_icloud="$out/libferrylight_icloud.rlib" \
    --extern serde_json="${serde[0]}" -L "dependency=$out/deps" -o "$out/probe"
timeout 240 "$out/probe"
python3 -B tests/fuzz_cli.py target/debug/ferrylight-replay
