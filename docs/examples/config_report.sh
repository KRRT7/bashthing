#!/usr/bin/env bash

set -euo pipefail

configuration=$'host=api.internal\nport=8443\ntimeout=30\nworkers=8'

lookup_setting() {
    printf '%s\n' "$configuration" | grep "^$1=" | cut -d= -f2
}

print_report() {
    local key value
    for key in host port timeout workers; do
        value="$(lookup_setting "$key")"
        printf '%-8s %s\n' "$key" "$value"
    done
}

for report_number in {1..4}; do
    printf '\nReport %d\n' "$report_number"
    print_report
done
