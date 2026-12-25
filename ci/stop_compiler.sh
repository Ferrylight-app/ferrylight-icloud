#!/usr/bin/env bash
# Resolve the installed toolchain before vault.sh replaces HOME. Never copy
# rustup settings, credentials or profile paths into the disposable HOME.
set -euo pipefail
if ! compiler=$(rustup which --toolchain 1.91.1 rustc 2>/dev/null) ||
   [[ $compiler != /*/rustc || ! -x $compiler ]]; then
    echo 'STOP_COMPILER unavailable' >&2
    exit 1
fi
export PATH="${compiler%/*}:$PATH"
unset RUSTUP_HOME CARGO_HOME RUSTUP_TOOLCHAIN
empty=$(mktemp -d)
trap 'rmdir "$empty"' EXIT
if ! version=$(env -i HOME="$empty" PATH="$PATH" rustc --version 2>/dev/null) ||
   [[ $version != 'rustc 1.91.1 '* ]]; then
    echo 'STOP_COMPILER version' >&2
    exit 1
fi
bash ci/keyring.sh "$1"
