#!/usr/bin/env bash

set -euo pipefail

records=$'alice:active\nbob:inactive\ncarol:active\ndave:active'

for iteration in {1..8}; do
    active_count="$(printf '%s\n' "$records" | grep -c ':active$')"
    names="$(printf '%s\n' "$records" | sed 's/:.*//')"
    printf 'iteration=%d active=%s names=%s\n' "$iteration" "$active_count" "${names//$'\n'/,}"
done
