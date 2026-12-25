#!/usr/bin/env bash
set -euo pipefail
trap 'printf "REFERENCE_STEP %d\n" "$LINENO" >&2' ERR
ref=7c6eb78437be996e15adb8716e23d187387dc518
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
git init -q "$dir/upstream"
git -C "$dir/upstream" fetch --no-tags --depth=1 https://github.com/icloud-photos-downloader/icloud_photos_downloader.git "$ref"
git -C "$dir/upstream" checkout --detach "$ref"
python3 -m venv "$dir/venv"
source "$dir/venv/bin/activate"
python -m pip install --only-binary=:all: --no-deps -r tests/reference.lock
export PYTHONPATH="$dir/upstream/src"
if [[ ${1:-} == compare ]]; then python -B ci/offline_timing.py ci/compare.py; exit 0; fi
test "$(git -C "$dir/upstream" rev-parse HEAD)" = "$ref"
export TZ=UTC
started=$(date +%s)
export FL_COMPARISONS="$PWD/target/comparisons.jsonl"
: >"$FL_COMPARISONS"
python -B tests/mobile_contract.py target/debug/ferrylight-cloud >/dev/null
python -B tests/reference.py target/debug/ferrylight-replay
python -B tests/sidecars.py target/debug/ferrylight-replay
python -B tests/reference_options.py
export FL_STREAMS="$PWD/target/reference-streams.jsonl"
: >"$FL_STREAMS"
OPTION_SOURCE="$ref" python -B tests/option_reference.py target/option-reference.json
OPTION_SOURCE="$ref" python -B tests/policy_pairs.py target/policy-reference.json
OPTION_SOURCE="$ref" python -B tests/automation_study.py target/automation-reference.json
python -B tests/automation_pairs.py
python -B tests/mirror.py --reference
python -B tests/storage_pairs.py target/debug/ferrylight-cloud
python -B tests/cli_reference.py target/debug/ferrylight-fetch
python -B tests/engine.py target/debug/ferrylight-fetch
COMPARE_REFERENCE=1 bash ci/keyring.sh target/debug/ferrylight-cloud
python -B ci/compatibility.py target "$started" "$(date +%s)"
