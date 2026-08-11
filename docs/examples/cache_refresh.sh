#!/usr/bin/env bash

set -euo pipefail

catalog=$'alpha:enabled\nbeta:disabled\ngamma:enabled\ndelta:enabled'

refresh_cache_entry() {
    local key state
    key="$1"
    sleep 0.012
    state="$(printf '%s\n' "$catalog" | grep "^$key:" | sed 's/.*://')"
    printf '%s=%s' "$key" "$state"
}

refresh_cache() {
    local key entry
    for key in alpha beta gamma delta; do
        entry="$(refresh_cache_entry "$key")"
        printf '%s\n' "$entry"
    done
}

for refresh_number in {1..3}; do
    printf 'refresh=%d\n' "$refresh_number"
    refresh_cache
done
