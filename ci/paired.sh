#!/usr/bin/env bash
set -euo pipefail
base=781d0d9e6de5c9c14fc67b740839247524f35e2a
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 -B tests/test_paired.py
git archive "$base" | tar -x -C "$tmp"
cp examples/measure.rs "$tmp/examples/measure.rs"
export CARGO_PROFILE_RELEASE_OPT_LEVEL=s
export CARGO_TARGET_DIR="$PWD/target"
(cd "$tmp" && cargo build --locked --release --example measure)
cp target/release/examples/measure "$tmp/base"
cargo build --locked --release --example measure
git rev-parse "$base" HEAD > target/revisions.txt
sha256sum examples/measure.rs >> target/revisions.txt
python3 -B tests/paired.py "$tmp/base" target/release/examples/measure target/paired.json
