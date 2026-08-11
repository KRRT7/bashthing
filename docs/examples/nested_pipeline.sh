#!/usr/bin/env bash

set -euo pipefail

normalize_record() {
    printf '%s' "$1" | sed 's/[[:space:]]\+/ /g' | tr '[:lower:]' '[:upper:]'
}

decorate_record() {
    local normalized
    normalized="$(normalize_record "$1")"
    printf '[%s] %s' "$(date +%s)" "$normalized"
}

process_batch() {
    local record decorated
    for record in "$@"; do
        decorated="$(decorate_record "$record")"
        printf '%s\n' "$decorated"
    done
}

for batch_number in {1..4}; do
    printf 'batch=%d\n' "$batch_number"
    process_batch "alpha   event" "beta    event" "gamma event"
done
