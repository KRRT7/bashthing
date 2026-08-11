#!/usr/bin/env bash

set -euo pipefail

load_item() {
    sleep 0.015
    printf 'item-%02d' "$1"
}

transform_item() {
    local item
    item="$(load_item "$1")"
    printf '%s' "$item" | sed 's/item/processed/'
}

run_queue() {
    local item_id result
    for item_id in {1..8}; do
        result="$(transform_item "$item_id")"
        printf '%s\n' "$result"
    done
}

run_queue
