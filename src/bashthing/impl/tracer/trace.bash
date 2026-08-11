#!/bin/bash
# bashthing tracer — injected via bash --init-file
# Uses DEBUG trap + $EPOCHREALTIME for per-command deterministic timing.
# Writes TSV trace records to fd specified by BASHTHING_FD.

if [[ "${BASH_VERSINFO[0]}" -lt 5 ]]; then
    echo "bashthing: requires bash 5.0+ (have ${BASH_VERSION})" >&2
    exit 1
fi

BASHTHING_TRACE_FD="${BASHTHING_FD:-3}"

bashthing_debug_trap() {
    local ts="$EPOCHREALTIME"
    local cmd="$BASH_COMMAND"

    # Walk the stack to find the first non-tracer frame
    local i src line func stack="" name
    for ((i=1; i<${#BASH_SOURCE[@]}; i++)); do
        if [[ "${BASH_SOURCE[$i]}" != *"trace.bash" ]]; then
            src="${BASH_SOURCE[$i]}"
            line="${BASH_LINENO[$((i-1))]}"
            func="${FUNCNAME[$i]}"
            break
        fi
    done
    src="${src:-$BASHTHING_TARGET}"
    line="${line:-0}"
    func="${func:-main}"

    for ((i=${#FUNCNAME[@]}-1; i>=1; i--)); do
        name="${FUNCNAME[$i]}"
        [[ "$name" == bashthing_* || "$name" == source ]] && continue
        [[ -n "$stack" ]] && stack+=";"
        stack+="${name:-main}"
    done
    [[ -z "$stack" ]] && stack="$func"

    # Skip tracer's own commands (trap setup, source, $0 fixup)
    [[ "$cmd" == *"bashthing_"* ]] && return
    [[ "$cmd" == *"BASHTHING_"* ]] && return
    [[ "$cmd" == 'source "$BASHTHING_TARGET"' ]] && return
    [[ "$cmd" == 'BASH_ARGV0="$BASHTHING_TARGET"' ]] && return

    printf '%s\t%s\t%s\t%d\t%s\t%s\t%s\n' \
        "$ts" "cmd" "$src" "$line" "$func" "$stack" "$cmd" >&"$BASHTHING_TRACE_FD"
}

bashthing_return_trap() {
    local ts="$EPOCHREALTIME"

    local i src line func
    for ((i=0; i<${#BASH_SOURCE[@]}; i++)); do
        if [[ "${BASH_SOURCE[$i]}" != *"trace.bash" ]]; then
            src="${BASH_SOURCE[$i]}"
            line="${BASH_LINENO[$i]}"
            func="${FUNCNAME[$i]}"
            break
        fi
    done
    src="${src:-$BASHTHING_TARGET}"
    line="${line:-0}"
    func="${func:-main}"

    printf '%s\t%s\t%s\t%d\t%s\t%s\t%s\n' \
        "$ts" "ret" "$src" "$line" "$func" "" "" >&"$BASHTHING_TRACE_FD"
}

bashthing_exit_trap() {
    local ts="$EPOCHREALTIME"
    printf '%s\t%s\t%s\t%d\t%s\t%s\t%s\n' \
        "$ts" "exit" "$BASHTHING_TARGET" "0" "main" "" "" >&"$BASHTHING_TRACE_FD"
}

bashthing_enable_debug_trap() {
    trap 'trap - DEBUG; bashthing_debug_trap; bashthing_enable_debug_trap' DEBUG
}

set -o functrace

bashthing_enable_debug_trap
trap 'trap - DEBUG; bashthing_return_trap; bashthing_enable_debug_trap' RETURN
trap 'trap - DEBUG; bashthing_exit_trap' EXIT

# The parent releases this gate only after every requested tracer is attached.
IFS= read -r -n 1 <&"$BASHTHING_START_FD"
exec {BASHTHING_START_FD}<&-

# Fix $0 so target scripts that use it for self-location work correctly
BASH_ARGV0="$BASHTHING_TARGET"

source "$BASHTHING_TARGET"
