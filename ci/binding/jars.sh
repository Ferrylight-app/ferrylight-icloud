#!/usr/bin/env bash
# Reject non-200 bodies and use only pinned Maven Central downloads.
set -euo pipefail
dest=$1
mkdir -p "$dest"
temp=
trap 'if [[ -f $temp ]]; then unlink "$temp"; fi' EXIT

describe() {
    local source=$1 host=$2 status=$3 path=$4 result size
    result=$(sha256sum < "$path")
    size=$(wc -c < "$path")
    actual=${result%% *}
    printf 'JVM artifact=%s source=%s host=%s status=%s bytes=%s expected=%s actual=%s\n' \
        "$file" "$source" "$host" "$status" "$size" "$hash" "$actual"
}

while read -r hash file suffix; do
    [[ $hash =~ ^[0-9a-f]{64}$ && $file =~ ^[A-Za-z0-9._-]+\.(jar|aar)$ && $suffix =~ ^[A-Za-z0-9._/-]+$ ]]
    if [[ -f "$dest/$file" ]]; then
        describe cache local n/a "$dest/$file"
        [[ $actual == "$hash" ]] || { echo "Invalid cached digest" >&2; exit 1; }
    else
        temp=$(mktemp "$dest/.fetch-XXXXXXXX")
        for host in maven-central.storage-download.googleapis.com repo.maven.apache.org repo1.maven.org; do
            : > "$temp"
            rc=0
            status=$(curl -q --write-out "%{http_code}" --proto '=https' --connect-timeout 10 --max-time 150 \
                --retry 1 --retry-max-time 30 -fs "https://$host/maven2/$suffix" -o "$temp") || rc=$?
            [[ $status =~ ^[0-9]{3}$ ]] || status=000
            # curl --fail treats 3xx as success. Never follow or install redirects.
            if [[ $rc != 0 || $status != 200 ]]; then
                describe "transport-$rc" "$host" "$status" "$temp"
                continue
            fi
            describe download "$host" "$status" "$temp"
            [[ $actual == "$hash" ]] || { echo "Invalid downloaded digest" >&2; exit 1; }
            mv "$temp" "$dest/$file"
            break
        done
    fi
    echo "$hash  $dest/$file" | sha256sum -c -
done < ci/binding/jvm.lock
