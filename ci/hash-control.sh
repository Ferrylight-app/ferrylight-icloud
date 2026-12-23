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
