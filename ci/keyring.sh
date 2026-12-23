#!/usr/bin/env bash
# Unpack the pinned Noble test helpers in a throwaway directory without sudo.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
while read -r sha deb; do
    # Change mirror only on transport failure. A completed response must
    # pass the original pinned checksum before any helper is unpacked.
    curl -fsSL --proto '=https' --retry 2 --retry-all-errors --max-time 60 \
        "https://mirrors.edge.kernel.org/ubuntu/$deb" -o "$tmp/helper.deb" ||
        curl -fsSL --proto '=https' --retry 2 --retry-all-errors --max-time 60 \
            "https://archive.ubuntu.com/ubuntu/$deb" -o "$tmp/helper.deb"
    echo "$sha  $tmp/helper.deb" | sha256sum -c -
    dpkg-deb -x "$tmp/helper.deb" "$tmp/root"
done < ci/keyring.lock
export PATH="$tmp/root/usr/bin:$PATH"
export LD_LIBRARY_PATH="$tmp/root/usr/lib/x86_64-linux-gnu"
bash tests/vault.sh "$1"
