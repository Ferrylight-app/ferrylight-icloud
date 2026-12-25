#!/usr/bin/env bash
# Build an unpublished source preview from a clean checkout.
set -euo pipefail
trap 'printf "PACKAGE_STEP %d\n" "$LINENO" >&2' ERR
test -z "$(git status --porcelain)"
j="$PWD/target/package-jvm"
printf "\nPACKAGE_BEGIN bindings\n" >&2
bash ci/binding/jars.sh "$j"
sha=$(git rev-parse HEAD)
printf "\nPACKAGE_BEGIN crate\n" >&2
cargo package --locked
name=ferrylight-icloud-0.1.0
out="$PWD/target/preview-$sha"
mkdir "$out"
cp "target/package/$name.crate" "$out/"
cp target/adp-witness.json target/option-reference.json "$out/"
export FL_STREAMS="$out/installed-streams.jsonl"
: >"$FL_STREAMS"
cp target/reference-streams.jsonl "$out/"
cp target/policy-reference.json "$out/"
cp target/automation-reference.json "$out/"
cd "$out"
printf '%s\n' "$sha" > COMMIT
sha256sum COMMIT "$name.crate" > SHA256SUMS
sha256sum -c SHA256SUMS
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
tar -xzf "$name.crate" -C "$temp"
cd "$temp/$name"
python3 -c 'import json,sys; assert json.load(open(".cargo_vcs_info.json"))["git"]["sha1"] == sys.argv[1]' "$sha"
export FL_PACKAGE_ID="fl-package-v1-$(sha256sum "$out/$name.crate" | cut -d' ' -f1)"
printf "\nPACKAGE_BEGIN install\n" >&2
cargo install --locked --offline --path . --root "$temp/root"
bin="$temp/root/bin"
for role in download cloud fetch; do
    test "$("$bin/ferrylight-$role" --package-id)" = "fl-role-v1-ferrylight-$role $FL_PACKAGE_ID"
done
export FL_SRP_WHEELS="$temp/testdeps"
printf "\nPACKAGE_BEGIN dependencies\n" >&2
python3 -m pip download --only-binary=:all: --require-hashes --no-deps -r tests/direct.lock -d "$FL_SRP_WHEELS"
# Independent pre-execution copies for hash validation, never executed by the consumer.
cp "$bin/ferrylight-cloud" "$out/cloud.bin"
cp "$bin/ferrylight-download" "$out/download.bin"
cp "$bin/ferrylight-fetch" "$out/fetch.bin"
chmod 600 "$out/"*.bin
export FL_DIRECT="$out/direct.json" FL_INSTALLED_OPTIONS="$out/option-installed.json"
export FL_OPTION_LOG="$temp/option-groups"
: >"$FL_OPTION_LOG"
printf "\nPACKAGE_BEGIN sdk\n" >&2
python3 tests/mcp.py "$bin/ferrylight-mcp"
python3 -I tests/sdk.py "$bin/ferrylight-mcp"
echo '{"status":200,"zone":"mine","records":[]}' | "$bin/ferrylight-page" | grep -Fx '{"items":[],"next":null}'
if echo '{' | "$bin/ferrylight-page"; then exit 1; fi
"$bin/ferrylight-replay" --library SharedSync-test --id a --directory "$temp" --name sample.bin < fixtures/library.json
printf abc | cmp - "$temp/sample.bin"
python3 -c 'import json; d=json.load(open("fixtures/library.json")); d["libraries"][1]["pages"][0]["changes"][0]["asset"]["assetDate"]={"value":0}; print(json.dumps(d))' > "$temp/metadata.json"
for format in xmp exif; do
    "$bin/ferrylight-replay" --library SharedSync-test --id a --sidecar "$format" --directory "$temp" --name item < "$temp/metadata.json"
    test -s "$temp/item.$format"
done
echo 'PASS installed metadata companions'
printf "\nPACKAGE_BEGIN mobile\n" >&2
python3 -B tests/mobile_contract.py "$bin/ferrylight-cloud"
printf "\nPACKAGE_BEGIN network\n" >&2
python3 tests/network.py "$bin/ferrylight-fetch"
printf "\nPACKAGE_BEGIN xmp\n" >&2
python3 -B tests/xmp_existing.py "$bin/ferrylight-download"
printf "\nPACKAGE_BEGIN gallery\n" >&2
python3 -B tests/gallery_preflight.py "$bin/ferrylight-download"
printf "\nPACKAGE_BEGIN watch\n" >&2
python3 -B ci/watch_interrupt.py "$bin/ferrylight-download"
printf "\nPACKAGE_BEGIN batch\n" >&2
python3 -B tests/batch.py "$bin/ferrylight-fetch"
python3 -B tests/mirror.py
python3 -B tests/unsupported.py "$bin"
printf "\nPACKAGE_BEGIN host\n" >&2
CARGO_TARGET_DIR="$temp/host" cargo build --offline --locked --release --example host
printf "\nPACKAGE_BEGIN kotlin\n" >&2
java -Xmx1g -cp "$j/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect \
  -cp "$j/kotlin-stdlib.jar" clients/Ferrylight.kt tests/KotlinConsumer.kt -d "$temp/client.jar"
export FL_PACKAGE_HOST="$temp/host/release/examples/host"
export FL_PACKAGE_CP="$temp/client.jar:$j/kotlin-stdlib.jar"
export FL_DELIVERY="$out/delivery.json" FL_ARCHIVE="$out/$name.crate"
printf "\nPACKAGE_BEGIN keyring\n" >&2
bash ci/stop_compiler.sh "$bin/ferrylight-cloud"
printf "\nPACKAGE_BEGIN reports\n" >&2
python3 -B tests/option_runs.py
echo 'PASS installed archive CLI and SDK checks complete'
