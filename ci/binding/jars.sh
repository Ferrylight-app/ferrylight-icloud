#!/usr/bin/env bash
# Mirrors are interchangeable only for a transport failure. A digest mismatch is terminal.
set -euo pipefail
dest=$1
mkdir -p "$dest"
temp=
trap 'if [[ -f $temp ]]; then unlink "$temp"; fi' EXIT
while read -r hash file suffix; do
    [[ $hash =~ ^[0-9a-f]{64}$ && $file =~ ^[A-Za-z0-9._-]+\.(jar|aar)$ && $suffix =~ ^[A-Za-z0-9._/-]+$ ]]
    if [[ ! -f "$dest/$file" ]]; then
        temp=$(mktemp "$dest/.fetch-XXXXXXXX")
        for host in repo.maven.apache.org maven-central.storage-download.googleapis.com repo1.maven.org; do
            if curl -q --proto '=https' --connect-timeout 10 --max-time 150 --retry 1 --retry-max-time 30 \
                    -fsS "https://$host/maven2/$suffix" -o "$temp"; then
                echo "$hash  $temp" | sha256sum -c -
                mv "$temp" "$dest/$file"
                break
            fi
        done
    fi
    echo "$hash  $dest/$file" | sha256sum -c -
done < ci/binding/jvm.lock
