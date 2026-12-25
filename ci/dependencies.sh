#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz -o "$tmp/deny.tar.gz"
echo "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c  $tmp/deny.tar.gz" | sha256sum -c -
tar xf "$tmp/deny.tar.gz" -C "$tmp" --strip-components=1 --wildcards '*/cargo-deny'
if [[ -n ${SECURITY_DIR:-} ]]; then
    "$tmp/cargo-deny" --locked --format json check -s > "$SECURITY_DIR/deny.jsonl" 2>&1
else
    "$tmp/cargo-deny" --locked check
fi
