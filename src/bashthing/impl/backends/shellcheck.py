"""ShellCheck backend — static analysis for performance anti-patterns."""

import json
import subprocess

from bashthing.api.v0.models import ShellcheckFinding
from bashthing.impl.util import which

PERF_CODES = {
    "SC2001",  # See if you can use ${variable//search/replace}
    "SC2002",  # Useless cat
    "SC2003",  # Use $(( )) for arithmetic
    "SC2004",  # $/${} unnecessary on arithmetic variables
    "SC2005",  # Useless echo
    "SC2006",  # Use $(...) notation instead of `...`
    "SC2012",  # Use find instead of ls to glob
    "SC2013",  # Use while read loop instead of for
    "SC2014",  # Use find with -exec
    "SC2038",  # Use -print0/-0 or find -exec + for xargs
    "SC2046",  # Quote to prevent word splitting (perf: fewer forks when correct)
    "SC2062",  # Use grep -c instead of wc -l
    "SC2086",  # Double quote to prevent globbing (avoids extra expansion work)
    "SC2129",  # Use { } to group redirections (fewer open/close cycles)
    "SC2155",  # Declare and assign separately (avoids masking return values, cleaner)
    "SC2162",  # Read without -r mangles backslashes
    "SC2185",  # Some finds recurse by default
}


def is_available() -> bool:
    return which("shellcheck") is not None


def run(script: str) -> list[ShellcheckFinding]:
    """Run ShellCheck on the target script, return perf-relevant findings.

    Returns: [(source_file, line, col, level, code, message), ...]
    """
    result = subprocess.run(
        ["shellcheck", "--format=json1", "--severity=style", str(script)],
        capture_output=True,
        text=True,
    )

    if not result.stdout.strip():
        return []

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    findings = []
    comments = data.get("comments", [])
    for item in comments:
        code = f"SC{item.get('code', '')}"
        if code not in PERF_CODES:
            continue
        findings.append(
            ShellcheckFinding(
                item.get("file", script),
                item.get("line", 0),
                item.get("column", 0),
                item.get("level", "style"),
                code,
                item.get("message", ""),
            )
        )
    return findings
