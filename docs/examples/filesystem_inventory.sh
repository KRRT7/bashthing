#!/usr/bin/env bash

set -euo pipefail

workspace="$(mktemp -d)"
trap 'rm -rf "$workspace"' EXIT

mkdir -p "$workspace/bin" "$workspace/config" "$workspace/docs"
printf '#!/usr/bin/env bash\necho build\n' >"$workspace/bin/build.sh"
printf '#!/usr/bin/env bash\necho test\n' >"$workspace/bin/test.sh"
printf 'mode=production\n' >"$workspace/config/app.conf"
printf 'workers=4\n' >"$workspace/config/workers.conf"
printf '# Project\n' >"$workspace/docs/README.md"

scan_extension() {
    find "$workspace" -type f -name "*.$1" | sort
}

for scan_number in {1..5}; do
    shell_files="$(scan_extension sh)"
    config_files="$(scan_extension conf)"
    printf 'scan=%d shell=%d config=%d\n' \
        "$scan_number" "$(printf '%s\n' "$shell_files" | grep -c .)" "$(printf '%s\n' "$config_files" | grep -c .)"
done
