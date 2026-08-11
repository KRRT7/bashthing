"""Flamegraph SVG generation from trace databases."""

import json
import sqlite3
from collections import defaultdict
from contextlib import closing
from pathlib import Path

from bashthing.impl.util import fmt_us


def generate(db_path: Path, output_svg: Path | None = None) -> Path:
    """Generate a flamegraph SVG from a trace database.

    Uses brendangregg's folded-stack format internally, then renders SVG.
    """
    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT timestamp_us, event_type, function_name, source_file, call_stack FROM trace_events ORDER BY id"
        ).fetchall()

    fallback_stacks: dict[str, int] = defaultdict(int)
    prev_cmd: tuple[int, str] | None = None
    previous_stack: tuple[str, ...] = ()
    has_events = False

    for ts, event_type, func, _, stack_json in rows:
        has_events = True
        if prev_cmd is not None:
            prev_ts, _ = prev_cmd
            duration = ts - prev_ts
            if duration > 0:
                fallback_stacks[";".join(previous_stack)] += duration
        if event_type == "cmd":
            prev_cmd = (ts, func)
            previous_stack = tuple(json.loads(stack_json)) if stack_json else (func,)

    if not has_events or not fallback_stacks:
        raise ValueError("No timed command events found in database")

    stacks = fallback_stacks

    if output_svg is None:
        output_svg = db_path.with_suffix(".svg")

    render_svg(stacks, output_svg)
    return output_svg


INTERACTIVE_JS = """\
<![CDATA[
var svg = document.querySelector("svg");
var frames = document.querySelectorAll("g.frame");
var tooltip = document.getElementById("tooltip");
var statusEl = document.getElementById("status");
var searchInput = document.getElementById("search-input");
var resetBtn = document.getElementById("reset-zoom");
var zoomedFrame = null;

function showTooltip(evt, g) {
    var name = g.getAttribute("data-name");
    var time = g.getAttribute("data-time");
    var pct = g.getAttribute("data-pct");
    tooltip.textContent = name + " (" + time + ", " + pct + "%)";
    tooltip.style.visibility = "visible";
    var ctm = svg.getScreenCTM();
    var x = (evt.clientX - ctm.e) / ctm.a;
    var y = (evt.clientY - ctm.f) / ctm.d;
    tooltip.setAttribute("x", x + 10);
    tooltip.setAttribute("y", y - 5);
}

function hideTooltip() {
    tooltip.style.visibility = "hidden";
}

function zoom(g) {
    if (!g) { resetZoom(); return; }
    zoomedFrame = g;
    var rect = g.querySelector("rect");
    var zx = parseFloat(rect.getAttribute("x"));
    var zw = parseFloat(rect.getAttribute("width"));
    var svgWidth = parseFloat(svg.getAttribute("width")) - 20;
    var scale = svgWidth / zw;
    var name = g.getAttribute("data-name");
    statusEl.textContent = "Zoomed: " + name + " (click background or press Escape to reset)";
    resetBtn.style.visibility = "visible";
    for (var i = 0; i < frames.length; i++) {
        var f = frames[i];
        var fr = f.querySelector("rect");
        var ft = f.querySelector("text");
        var fx = parseFloat(fr.getAttribute("data-ox"));
        var fw = parseFloat(fr.getAttribute("data-ow"));
        var newX = 10 + (fx - zx) * scale;
        var newW = fw * scale;
        if (newX + newW < 10 || newX > svgWidth + 10) {
            f.style.display = "none";
        } else {
            f.style.display = "";
            fr.setAttribute("x", Math.max(10, newX));
            fr.setAttribute("width", Math.min(newW, svgWidth + 10 - Math.max(10, newX)));
            if (ft) {
                ft.setAttribute("x", Math.max(10, newX) + 3);
            }
        }
    }
}

function resetZoom() {
    zoomedFrame = null;
    statusEl.textContent = "";
    resetBtn.style.visibility = "hidden";
    for (var i = 0; i < frames.length; i++) {
        var f = frames[i];
        var fr = f.querySelector("rect");
        var ft = f.querySelector("text");
        fr.setAttribute("x", fr.getAttribute("data-ox"));
        fr.setAttribute("width", fr.getAttribute("data-ow"));
        if (ft) { ft.setAttribute("x", parseFloat(fr.getAttribute("data-ox")) + 3); }
        f.style.display = "";
        f.style.opacity = "1";
    }
}

function search(term) {
    if (!term) {
        for (var i = 0; i < frames.length; i++) {
            frames[i].style.opacity = "1";
        }
        return;
    }
    var re;
    try { re = new RegExp(term, "i"); } catch(e) { return; }
    for (var i = 0; i < frames.length; i++) {
        var name = frames[i].getAttribute("data-name");
        frames[i].style.opacity = re.test(name) ? "1" : "0.3";
    }
}

svg.addEventListener("mousemove", function(evt) {
    var g = evt.target.closest("g.frame");
    if (g) { showTooltip(evt, g); } else { hideTooltip(); }
});

svg.addEventListener("click", function(evt) {
    var g = evt.target.closest("g.frame");
    if (g) { zoom(g); } else { resetZoom(); }
});

document.addEventListener("keydown", function(evt) {
    if (evt.key === "Escape") { resetZoom(); }
});

if (searchInput) {
    searchInput.addEventListener("input", function() { search(this.value); });
}
if (resetBtn) {
    resetBtn.addEventListener("click", function(evt) { evt.stopPropagation(); resetZoom(); });
}
]]>
"""


def render_svg(stacks: dict[str, int], output: Path) -> None:
    """Render an interactive flamegraph SVG from folded stacks."""
    total_time = sum(stacks.values())
    if total_time == 0:
        total_time = 1

    width = 1200
    row_height = 18
    font_size = 11
    header_height = 80

    max_depth = max((s.count(";") + 1 for s in stacks), default=1)
    height = (max_depth + 2) * row_height + header_height + 40

    # Build frame data: for each stack, attribute time at each depth
    frames: dict[tuple[str, ...], int] = defaultdict(int)
    for stack, duration in stacks.items():
        parts = stack.split(";")
        for depth in range(len(parts)):
            frames[tuple(parts[: depth + 1])] += duration

    sorted_frames = sorted(frames.items(), key=lambda item: (len(item[0]), item[0]))

    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"'
        f' width="{width}" height="{height}"'
        f' viewBox="0 0 {width} {height}" font-family="monospace" font-size="{font_size}">\n',
        "<defs>\n",
        '<style type="text/css">\n',
        "g.frame:hover rect { stroke: #000; stroke-width: 0.5; }\n",
        "g.frame { cursor: pointer; }\n",
        "#tooltip { font-size: 12px; pointer-events: none; }\n",
        "#search-input { font-size: 12px; }\n",
        "#reset-zoom { cursor: pointer; fill: #0066cc; }\n",
        "</style>\n",
        "</defs>\n",
        '<rect width="100%" height="100%" fill="#f8f8f8" id="background"/>\n',
        # Title
        f'<text x="{width // 2}" y="20" text-anchor="middle" font-size="14" font-weight="bold">'
        f"bashthing flamegraph — total: {fmt_us(total_time)}</text>\n",
        # Status bar for zoom
        '<text x="10" y="38" id="status" font-size="11" fill="#555"></text>\n',
        f'<text x="{width - 10}" y="38" text-anchor="end" id="reset-zoom"'
        f' font-size="11" style="visibility:hidden">[Reset Zoom]</text>\n',
        # Search box (foreignObject for HTML input)
        '<foreignObject x="10" y="44" width="250" height="26">\n',
        '<body xmlns="http://www.w3.org/1999/xhtml" style="margin:0;padding:0">\n',
        '<input id="search-input" type="text" placeholder="Search frames..."'
        ' style="width:240px;height:20px;padding:2px 4px;border:1px solid #ccc;'
        'border-radius:3px;font-family:monospace;font-size:11px"/>\n',
        "</body>\n",
        "</foreignObject>\n",
    ]

    # Render frames
    x_offset: dict[int, float] = defaultdict(float)
    for path, duration in sorted_frames:
        depth = len(path) - 1
        func = path[-1]
        x = x_offset[depth]
        w = (duration / total_time) * (width - 20)
        if w < 1:
            continue
        y = height - 40 - (depth + 1) * row_height
        pct = round(duration / total_time * 100, 2)

        # Color: warm gradient based on self-time ratio
        ratio = duration / total_time
        r = min(255, int(200 + ratio * 55))
        g = max(0, int(200 - ratio * 200))
        b = 50

        escaped_func = escape_xml(func)
        svg_parts.append(
            f'<g class="frame" data-name="{escaped_func}" data-time="{fmt_us(duration)}" data-pct="{pct}">'
            f'<rect x="{10 + x:.1f}" y="{y}" width="{w:.1f}" height="{row_height - 1}" '
            f'fill="rgb({r},{g},{b})" rx="1" data-ox="{10 + x:.1f}" data-ow="{w:.1f}"/>'
        )
        if w > 40:
            text = func if len(func) * 7 < w else func[: int(w / 7) - 2] + ".."
            svg_parts.append(
                f'<text x="{10 + x + 3:.1f}" y="{y + row_height - 5}" fill="#333">{escape_xml(text)}</text>'
            )
        svg_parts.append("</g>\n")
        x_offset[depth] = x + w

    # Tooltip text element
    svg_parts.append(
        '<text id="tooltip" x="0" y="0" fill="#000" style="visibility:hidden" font-weight="bold"></text>\n'
    )

    # Embedded JavaScript
    svg_parts.append(f"<script>\n{INTERACTIVE_JS}</script>\n")
    svg_parts.append("</svg>\n")

    with open(output, "w") as f:
        f.writelines(svg_parts)


def escape_xml(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
