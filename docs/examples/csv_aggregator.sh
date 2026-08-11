#!/usr/bin/env bash

set -euo pipefail

csv_file="$(mktemp)"
trap 'rm -f "$csv_file"' EXIT

printf '%s\n' \
    'region,product,amount' \
    'north,widget,120' \
    'south,gadget,90' \
    'north,gadget,75' \
    'west,widget,110' \
    'south,widget,140' \
    'west,gadget,65' >"$csv_file"

total_for_region() {
    awk -F, -v region="$1" 'NR > 1 && $1 == region { total += $3 } END { print total + 0 }' "$csv_file"
}

for report_number in {1..4}; do
    printf 'report=%d' "$report_number"
    for region in north south west; do
        total="$(total_for_region "$region")"
        printf ' %s=%s' "$region" "$total"
    done
    printf '\n'
done
