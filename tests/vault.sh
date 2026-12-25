#!/usr/bin/env bash
# Never connect to a logged-in user's session.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME=$tmp XDG_RUNTIME_DIR=$tmp XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config
unset DBUS_SESSION_BUS_ADDRESS GNOME_KEYRING_CONTROL DISPLAY
dbus-run-session -- bash -ec '
    openssl rand -hex 32 | gnome-keyring-daemon --unlock --components=secrets >/dev/null
    gnome-keyring-daemon --start --components=secrets >/dev/null
    echo
    export FERRYLIGHT_TEST_VAULT=disposable
    if [[ -n ${FL_DELIVERY:-} ]]; then
        printf "\nPACKAGE_BEGIN race\n" >&2
        python3 -B tests/retention_race.py "$1"
        if [[ -n ${FL_INSTALLED_OPTIONS:-} ]]; then
            printf "\nPACKAGE_BEGIN backup\n" >&2
            python3 -B tests/direct.py "$1" --backup-controls
            printf "\nPACKAGE_BEGIN inode\n" >&2
            python3 -B tests/direct.py "$1" --backup-inode
            printf "\nPACKAGE_BEGIN options\n" >&2
            python3 -B tests/direct.py "$1" --options
        fi
        if [[ -n ${FL_INSTALLED_OPTIONS:-} ]]; then
            printf "\nPACKAGE_BEGIN automation\n" >&2
            python3 -B tests/direct.py "$1" --automation
        fi
        printf "\nPACKAGE_BEGIN direct\n" >&2
        python3 -B tests/direct.py "$1"
        printf "\nPACKAGE_BEGIN delivery\n" >&2
        python3 -B tests/delivery.py "$(dirname "$1")/ferrylight-fetch"
    fi
    if [[ -n ${FL_PACKAGE_HOST:-} ]]; then
        printf "\nPACKAGE_BEGIN installed\n" >&2
        python3 -B tests/installed.py "$(dirname "$1")" "$FL_PACKAGE_HOST" "$FL_PACKAGE_CP"
    fi
    printf "\nPACKAGE_BEGIN cloud\n" >&2
    python3 tests/cloud.py "$1"
' -- "$1"
printf "\nPACKAGE_BEGIN vault\n" >&2
python3 -B tests/vault_pair.py "$1"
