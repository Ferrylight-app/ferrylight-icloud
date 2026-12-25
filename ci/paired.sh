#!/usr/bin/env bash
set -euo pipefail
base=781d0d9e6de5c9c14fc67b740839247524f35e2a
case ${1:-all} in
  all) bash "$0" build; bash "$0" measure; exit ;;
  build)
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    python3 -B tests/test_paired.py
    git archive "$base" | tar -x -C "$tmp"
    cp examples/measure.rs "$tmp/examples/measure.rs"
    export CARGO_PROFILE_RELEASE_OPT_LEVEL=s
    export CARGO_TARGET_DIR="$PWD/target"
    mkdir -p target/timers
    (cd "$tmp" && cargo build --locked --release --example measure)
    cp target/release/examples/measure target/timers/base
    cargo build --locked --release --example measure
    cp target/release/examples/measure target/timers/candidate
    git rev-parse "$base" HEAD > target/timers/revisions.txt
    sha256sum examples/measure.rs >> target/timers/revisions.txt
    rustc -V > target/timers/compiler
    (cd target/timers && sha256sum base candidate compiler revisions.txt > SHA256SUMS)
    if [[ -n ${GITHUB_OUTPUT:-} ]]; then
      echo "digest=$(sha256sum target/timers/SHA256SUMS | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
    fi
    ;;
  measure)
    if [[ -n ${GITHUB_ACTIONS:-} || -n ${BUILD_DIGEST:-} ]]; then
      test "$(sha256sum target/timers/SHA256SUMS | cut -d' ' -f1)" = "$BUILD_DIGEST"
    fi
    (cd target/timers && sha256sum -c SHA256SUMS)
    printf '%s\n' "$base" "$(git rev-parse HEAD)" | diff - <(head -2 target/timers/revisions.txt)
    tail -1 target/timers/revisions.txt | sha256sum -c -
    cp target/timers/revisions.txt target/
    chmod 700 target/timers/{base,candidate}
    PYTHONPATH=$PWD/ci python3 -B ci/offline_timing.py tests/paired.py target/timers/base target/timers/candidate target/paired.json
    ;;
  *) exit 2 ;;
esac
