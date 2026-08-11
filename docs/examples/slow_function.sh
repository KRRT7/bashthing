#!/usr/bin/env bash

set -euo pipefail

fetch_record() {
    sleep 0.02
    printf 'record-%s' "$1"
}

for record_id in {1..5}; do
    record="$(fetch_record "$record_id")"
    printf '%s\n' "$record"
done
