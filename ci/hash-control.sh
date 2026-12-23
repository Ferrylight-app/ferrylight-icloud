#!/usr/bin/env bash
# Positive control in an independent throw-away database. Never run this input.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/input"
cat > "$tmp/input/control.py" <<'PY'
import getpass
import hashlib

def bad_storage():
    password = getpass.getpass("Password")
    return hashlib.sha256(password.encode()).hexdigest()
PY
queries=("$(dirname "$CODEQL")"/qlpacks/codeql/python-queries/*/Security/CWE-327/WeakSensitiveDataHashing.ql)
test "${#queries[@]}" -eq 1
test -f "${queries[0]}"
"$CODEQL" database create "$tmp/db" --source-root="$tmp/input" --language=python --build-mode=none
"$CODEQL" database analyze "$tmp/db" "${queries[0]}" --format=sarifv2.1.0 --output="$tmp/control.sarif"
python3 - "$tmp/control.sarif" <<'PY'
import json,sys
run,=json.load(open(sys.argv[1]))["runs"]
if not any(hit["ruleId"]=="py/weak-sensitive-data-hashing" for hit in run["results"]):
    sys.exit("Missing positive control")
print("Detected py/weak-sensitive-data-hashing in disposable positive control")
PY

# Use the same extracted Rust dependency graph as the scan. The intentionally
# unsafe control lives only in this throwaway source root and is never executed.
mkdir -p "$tmp/rust/src"
cp Cargo.toml Cargo.lock "$tmp/rust/"
cat > "$tmp/rust/src/lib.rs" <<'RS'
use sha2::{Digest,Sha256};
pub fn bad_storage(password: &[u8]) -> [u8;32] {
    Sha256::digest(password).into()
}
RS
mapfile -t rust_queries < <(grep -rl --include='*.ql' 'rust/weak-sensitive-data-hashing' "$(dirname "$CODEQL")"/qlpacks/codeql/rust-queries/*/)
test "${#rust_queries[@]}" = 1
"$CODEQL" database create "$tmp/rust-db" --source-root="$tmp/rust" --language=rust --build-mode=none
"$CODEQL" database analyze "$tmp/rust-db" "${rust_queries[0]}" --format=sarifv2.1.0 --output="$tmp/rust.sarif"
python3 - "$tmp/rust.sarif" <<'PY'
import json,sys
run,=json.load(open(sys.argv[1]))["runs"]
if not any(hit["ruleId"]=="rust/weak-sensitive-data-hashing" for hit in run["results"]):
    sys.exit("Missing Rust positive control")
print("Detected rust/weak-sensitive-data-hashing in disposable positive control")
PY
