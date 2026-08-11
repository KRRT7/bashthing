#!/usr/bin/env bash

set -euo pipefail

log_file="$(mktemp)"
trap 'rm -f "$log_file"' EXIT

for request_id in {1..60}; do
    case $((request_id % 3)) in
        0) level=ERROR ;;
        1) level=INFO ;;
        2) level=WARN ;;
    esac
    service="service-$((request_id % 5))"
    printf '%d|%s|%s|request completed\n' "$request_id" "$level" "$service" >>"$log_file"
done

count_level() {
    grep -c "|$1|" "$log_file"
}

top_service() {
    awk -F'|' '{print $3}' "$log_file" | sort | uniq -c | sort -nr | head -1
}

for refresh in {1..5}; do
    errors="$(count_level ERROR)"
    warnings="$(count_level WARN)"
    busiest="$(top_service)"
    printf 'refresh=%d errors=%s warnings=%s busiest=%s\n' "$refresh" "$errors" "$warnings" "$busiest"
done
