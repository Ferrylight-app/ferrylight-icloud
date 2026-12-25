#!/usr/bin/env bash
# Unpack the pinned Noble test helpers in a throwaway directory without sudo.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch_helper() {
    local mirror=$1 status
    curl -fsSL --proto '=https' --retry 2 --retry-all-errors --max-time 60 \
        "https://$mirror/ubuntu/$deb" -o "$tmp/helper.deb" && return 0
    status=$?
    printf 'HELPER_FETCH %d %s %d\n' "$index" "$mirror" "$status" >&2
    return "$status"
}
index=0
while read -r sha deb; do
    ((++index))
    # Change mirror only on transport failure. A completed response must
    # pass the original pinned checksum before any helper is unpacked.
    fetch_helper mirrors.edge.kernel.org || fetch_helper archive.ubuntu.com
    echo "$sha  $tmp/helper.deb" | sha256sum -c -
    dpkg-deb -x "$tmp/helper.deb" "$tmp/root"
done < ci/keyring.lock
export PATH="$tmp/root/usr/bin:$PATH"
export LD_LIBRARY_PATH="$tmp/root/usr/lib/x86_64-linux-gnu"
bash tests/vault.sh "$1"
