"""Compact request flow and shared source previews."""

from html import escape

from .breakpoints import REQUEST_NODES, STAGE_NAMES, Pin
from .models import Finding, FindingPreview, Report, safe_text
from .source_text import source_lines

# Pin the original stage to the nearest of the six visible parts of the request.
LANES = {
    "user": {"user", "prompt"},
    "api": {"api", "model-call"},
    "model": {"model", "response", "agent-loop", "retrieval"},
    "model-output": {"model-output", "read-output"},
    "code": {"code", "send-reply", "tools"},
    "reply": {"reply", "operations"},
}

IMPACT = {
    "PC001": "Slow calls can stall",
    "PC002": "Brief outages fail requests",
    "PC003": "Long replies cost more",
    "PC004": "Crashes on bad JSON",
    "PC005": "Tools can act on bad inputs",
    "PC006": "User text steers model",
    "PC007": "Model replies can run commands",
    "PC008": "Credentials can be reused",
    "PC009": "Agents can run indefinitely",
    "PC010": "Replies can stop midway",
    "PC011": "Bad answers can slip through",
    "PC012": "Failures are hard to trace",
    "PC013": "Heavy use can run up costs",
    "PC014": "Updates can break replies",
    "PC015": "Context can crowd out instructions",
}


def marker(pin: Pin) -> str:
    severity = pin.finding.severity
    stage = STAGE_NAMES[pin.check.stage]
    label = f"Go to check {pin.number} · {stage} · {severity}"
    return (
        f'<a class="pin severity-{severity}" href="#finding-{pin.number}" '
        f'data-rule="{pin.finding.rule_id}" data-stage="{pin.check.stage}" '
        f'aria-label="{escape(label)}" title="{escape(label)}">{pin.number}</a>'
    )


def breakpoint_map(pins: list[Pin]) -> str:
    staged: dict[str, list[str]] = {stage: [] for stage in REQUEST_NODES}
    lane_by_stage = {stage: node for node, stages in LANES.items() for stage in stages}
    for pin in pins:
        staged[lane_by_stage[pin.check.stage]].append(marker(pin))
    nodes = "".join(
        f'<li class="lane" data-node="{stage}"><span class="node">{STAGE_NAMES[stage]}</span>'
        f'<div class="pins">{"".join(staged[stage])}</div></li>'
        for stage in REQUEST_NODES
    )
    return f"""
<section class="diagram" aria-labelledby="map-title">
  <h2 id="map-title">Breakpoint map</h2>
  <div class="flow"><span class="request-dot" aria-hidden="true"></span>
    <ol aria-label="Request path">{nodes}</ol>
  </div>
</section>"""


def preview_label(finding: Finding, preview: FindingPreview) -> str:
    if preview.patch_lines:
        return f"{preview.patch_lines}-line fix"
    return f"{len(source_lines(finding.fix))}-line example"


def fix_content(finding: Finding, preview: FindingPreview, *, source: bool = False) -> str:
    before = preview.before or ([preview.source_line] if preview.source_line else [])
    after = preview.after or [safe_text(line.expandtabs(4)) for line in finding.fix.splitlines()]
    before_text = escape("\n".join(before)) if before else "Source line unavailable"
    after_text = escape("\n".join(after))
    original = ""
    highlight = source and bool(preview.source_line)
    before_class = "diff-before"
    if highlight and preview.source_line in before:
        before_class += " source-line"
    elif highlight:
        original = f'<pre class="source-line"><code>{escape(preview.source_line)}</code></pre>'
    kind = "Patch preview" if preview.patch_lines else "Example fix"
    return f"""
<div class="fix-content">
  {original}
  <span class="fix-kind">{kind}</span>
  <div class="diff">
    <div><span class="detail-label">Before</span><pre class="{before_class}"><code>{before_text}</code></pre></div>
    <div><span class="detail-label">After</span><pre class="diff-after"><code>{after_text}</code></pre></div>
  </div>
</div>"""


def priority_section(report: Report, pins: list[Pin]) -> str:
    if not pins:
        return ""
    rows = []
    for pin in pins[:3]:
        item = pin.finding
        preview = report.previews.get(item.id, FindingPreview())
        stage = STAGE_NAMES[pin.check.stage]
        rows.append(f"""
<details class="priority severity-{item.severity}" id="priority-{pin.number}">
  <summary>
    <span class="priority-number" aria-hidden="true">{pin.number}</span>
    <span class="priority-risk">{IMPACT[item.rule_id]}</span>
    <span class="priority-location" title="{escape(item.path)}:{item.line}">{stage}<span class="priority-file"> · {escape(item.path)}:{item.line}</span></span>
    <span class="fix-size">{preview_label(item, preview)}</span>
    <span class="fix-toggle"><span>Show fix</span><span>Hide fix</span></span>
  </summary>
  <div class="priority-body">
    <p><a href="#finding-{pin.number}">{escape(item.path)}:{item.line}</a> · {escape(pin.check.action)}</p>
    {fix_content(item, preview)}
  </div>
</details>""")
    return f"""
<section class="priority-section" aria-labelledby="fix-first">
  <h2 id="fix-first">Fix these first</h2><div class="priority-list">{"".join(rows)}</div>
</section>"""
