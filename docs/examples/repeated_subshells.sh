#!/usr/bin/env bash

set -euo pipefail

normalize_name() {
    printf '%s' "$1" | tr '[:lower:]' '[:upper:]'
}

for name in alice bob carol dave erin frank; do
    normalized="$(normalize_name "$name")"
    timestamp="$(date +%s)"
    printf '%s:%s\n' "$timestamp" "$normalized"
done
