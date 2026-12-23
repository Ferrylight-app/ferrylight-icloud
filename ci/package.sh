#!/usr/bin/env bash
# Build an unpublished source preview from a clean checkout.
set -euo pipefail
test -z "$(git status --porcelain)"
sha=$(git rev-parse HEAD)
cargo package --locked
name=ferrylight-icloud-0.1.0
out="$PWD/target/preview-$sha"
mkdir "$out"
cp "target/package/$name.crate" "$out/"
cd "$out"
printf '%s\n' "$sha" > COMMIT
sha256sum COMMIT "$name.crate" > SHA256SUMS
sha256sum -c SHA256SUMS
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
tar -xzf "$name.crate" -C "$temp"
cd "$temp/$name"
python3 -c 'import json,sys; assert json.load(open(".cargo_vcs_info.json"))["git"]["sha1"] == sys.argv[1]' "$sha"
cargo install --locked --offline --path . --root "$temp/root"
bin="$temp/root/bin"
python3 tests/mcp.py "$bin/ferrylight-mcp"
python3 -I tests/sdk.py "$bin/ferrylight-mcp"
echo '{"status":200,"zone":"mine","records":[]}' | "$bin/ferrylight-page" | grep -Fx '{"items":[],"next":null}'
if echo '{' | "$bin/ferrylight-page"; then exit 1; fi
"$bin/ferrylight-replay" --library SharedSync-test --id a --directory "$temp" --name sample.bin < fixtures/library.json
printf abc | cmp - "$temp/sample.bin"
python3 tests/network.py "$bin/ferrylight-fetch"
bash ci/keyring.sh "$bin/ferrylight-cloud"
echo 'PASS installed archive CLI and SDK checks complete'
