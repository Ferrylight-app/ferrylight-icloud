#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL https://github.com/gitleaks/gitleaks/releases/download/v8.28.0/gitleaks_8.28.0_linux_x64.tar.gz -o "$tmp/gitleaks.tar.gz"
echo "a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb  $tmp/gitleaks.tar.gz" | sha256sum -c -
tar -xzf "$tmp/gitleaks.tar.gz" -C "$tmp" gitleaks
args=()
if [[ -n ${SECURITY_DIR:-} ]]; then
    args=(--report-format json --report-path "$SECURITY_DIR/leaks.json")
fi
"$tmp/gitleaks" git --redact --no-banner "${args[@]}" .
