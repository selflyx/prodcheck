"""Self-contained HTML report for ProdCheck scan results."""

# Adapted from GoogleChrome/lighthouse (Apache-2.0), report/renderer/category-renderer.js
# Adapted from GoogleChrome/lighthouse (Apache-2.0), report/renderer/report-renderer.js
# Adapted from GoogleChrome/lighthouse (Apache-2.0), report/renderer/report-utils.js
# Adapted from GoogleChrome/lighthouse (Apache-2.0), report/assets/templates.html
# Copyright 2017, 2018, 2023 Google LLC; rewritten for ProdCheck's data and theme.

from datetime import UTC
from html import escape

from . import __version__
from .breakpoints import CHECKS, Pin, ranked_groups, summary_line
from .models import HIGH_OVERALL_CAP, FindingPreview, Report
from .overview_html import IMPACT, breakpoint_map, fix_content, priority_section
from .overview_styles import CSS
from .rules import CATEGORIES, OWASP_URL, RULES

CATEGORY_DESCRIPTION = {
    "Reliability": "Can the app keep responding when the model is slow or unavailable?",
    "Security": "Can the app keep user input, model replies, and credentials within safe boundaries?",
    "Cost": "Does the app limit how much model work a request can trigger?",
    "Quality": "Can the app handle model replies and catch mistakes before they reach users?",
}
PASSED_LABELS = {
    "PC001": "Model requests have a time limit",
    "PC002": "A retry policy is configured",
    "PC003": "Replies have a size limit",
    "PC008": "No likely saved credentials found",
    "PC010": "Errors in streamed replies are handled",
    "PC011": "Model tests were found",
    "PC012": "Request logging or tracing was found",
    "PC013": "Request rate or budget controls were found",
}


def score_band(score: int) -> str:
    if score >= 90:
        return "green"
    if score >= 50:
        return "orange"
    return "red"


def gauge(label: str, score: int, *, overall: bool = False, section: bool = False) -> str:
    extra = " gauge-overall" if overall else " gauge-section" if section else ""
    animated = " animated" if overall else ""
    arc = (
        f'<circle class="gauge-arc{animated}" cx="50" cy="50" r="44" '
        f'pathLength="100" stroke-dasharray="{score} 100" transform="rotate(-90 50 50)"/>'
        if score
        else ""
    )
    accessible = (
        f'<meter class="sr-only" aria-label="{label}" min="0" max="100" value="{score}">'
        f"{score} out of 100</meter>"
        if overall or section
        else ""
    )
    unit = "<small> / 100</small>" if overall else ""
    return (
        f'<span class="gauge band-{score_band(score)}{extra}" data-category="{label}" data-score="{score}">'
        f'{accessible}<svg viewBox="0 0 100 100" aria-hidden="true" focusable="false">'
        f'<circle class="gauge-base" cx="50" cy="50" r="44"/>{arc}</svg>'
        f'<span class="gauge-value" aria-hidden="true">{score}{unit}</span></span>'
    )


def scoreboard(report: Report, score: int) -> str:
    links = "".join(
        f'<a class="category-link" href="#{name.lower()}" '
        f'aria-label="{name}, {report.categories[name]} out of 100">'
        f"{gauge(name, report.categories[name])}<span>{name}</span></a>"
        for name in CATEGORIES
    )
    note = (
        f"High findings cap the overall score at {HIGH_OVERALL_CAP}."
        if report.severity_counts["high"]
        else "Rounded category average."
    )
    return f"""
<section class="scoreboard" id="scores" aria-label="Score overview">
  <div class="score-row">
    <div class="overall">{gauge("Overall score", score, overall=True)}
      <span>Overall</span><strong>Grade {escape(report.grade or "")}</strong>
    </div>
    <nav class="category-gauges" aria-label="Jump to category audits">{links}</nav>
  </div>
  <p class="score-note">{note}</p>
</section>"""


def legend() -> str:
    return (
        '<ul class="score-scale" aria-label="Score bands">'
        '<li class="band-red">0–49</li><li class="band-orange">50–89</li>'
        '<li class="band-green">90–100</li></ul>'
    )


def audit(report: Report, sites: list[Pin]) -> str:
    pin = sites[0]
    item = pin.finding
    preview = report.previews.get(item.id, FindingPreview())
    impact = f"{preview.patch_lines}-line fix" if preview.patch_lines else IMPACT[item.rule_id]
    display_impact = escape(impact)
    if len(sites) > 1:
        impact = f"{len(sites)} sites · {impact}"
        display_impact = f'{len(sites)} sites<span class="impact-extra"> · {display_impact}</span>'
    evidence = []
    for site in sites:
        found = site.finding
        captured = report.previews.get(found.id, FindingPreview())
        evidence.append(
            f'<div class="audit-site"><span class="source-location">'
            f"{escape(found.path)}:{found.line}</span>{fix_content(found, captured, source=True)}</div>"
        )
    return f"""
<details class="audit" data-severity="{item.severity}" data-rule="{item.rule_id}" data-sites="{len(sites)}">
  <summary class="audit-row" id="finding-{pin.number}">
    <span class="severity-icon severity-{item.severity}" aria-label="{item.severity.title()}" role="img"></span>
    <span class="audit-title" title="{escape(pin.check.title)}">{escape(pin.check.title)}</span>
    <span class="audit-impact" title="{escape(impact)}">{display_impact}</span>
    <span class="chevron" aria-hidden="true"></span>
  </summary>
  <div class="audit-body">
    <p>{escape(pin.check.risk)}</p>
    {"".join(evidence)}
    <div class="rule-meta"><span>{item.rule_id}</span> · <a href="{OWASP_URL}">OWASP {escape(item.owasp)}</a></div>
  </div>
</details>"""


def check_group(title: str, css_class: str, labels: dict[str, str], *, empty: str) -> str:
    rows = "".join(
        f'<li>{escape(label)} <span class="rule-meta">{rule}</span></li>'
        for rule, label in labels.items()
    )
    body = f"<ul>{rows}</ul>" if rows else f"<p>{empty}</p>"
    return f"""
<details class="check-group {css_class}">
  <summary>{title} ({len(labels)}) <span class="chevron" aria-hidden="true"></span></summary>
  <div class="check-group-body">{body}</div>
</details>"""


def category_panel(report: Report, name: str, groups: list[list[Pin]]) -> str:
    slug = name.lower()
    passed = {
        rule: PASSED_LABELS.get(rule, CHECKS[rule].title)
        for rule in report.passed_checks
        if RULES[rule].category == name
    }
    not_applicable = {
        rule: CHECKS[rule].title for rule in report.not_applicable_checks if RULES[rule].category == name
    }
    passed_group = check_group("Passed checks", "passed", passed, empty="No confirmed passes.")
    na_group = check_group(
        "Not applicable", "not-applicable", not_applicable, empty="No checks in this group."
    )
    return f"""
<section class="category" id="{slug}" tabindex="-1" aria-labelledby="{slug}-title">
  <div class="category-header">
    {gauge(name, report.categories[name], section=True)}
    <div><h2 id="{slug}-title">{name}</h2><p>{CATEGORY_DESCRIPTION[name]}</p>{legend()}</div>
  </div>
  {"".join(audit(report, sites) for sites in groups)}
  {passed_group}{na_group}
</section>"""


def footer(report: Report) -> str:
    scanned = report.scanned_at.astimezone(UTC)
    instant = scanned.isoformat(timespec="seconds").replace("+00:00", "Z")
    return f"""
<footer class="run-info page">
  <ul>
    <li>Scanned at <time datetime="{instant}">{scanned:%Y-%m-%d %H:%M UTC}</time></li>
    <li>{report.files_scanned} files scanned</li><li>{report.model_calls} model calls found</li>
    <li>ProdCheck {__version__}</li><li><a href="https://selflyx.com">Built by Selflyx</a></li>
  </ul>
</footer>"""


def render_html(report: Report) -> str:
    if report.score is None:
        content = f'<p class="coverage">{escape(report.coverage_message)}</p>'
    else:
        groups = ranked_groups(report)
        pins = [sites[0] for sites in groups]
        by_category: dict[str, list[list[Pin]]] = {name: [] for name in CATEGORIES}
        for sites in groups:
            by_category[sites[0].finding.category].append(sites)
        sentence = escape(summary_line(pins, graded=True))
        sections = "".join(category_panel(report, name, by_category[name]) for name in CATEGORIES)
        content = (
            scoreboard(report, report.score)
            + f'<p class="risk-summary" id="summary">{sentence}</p>'
            + breakpoint_map(pins)
            + priority_section(report, pins)
            + sections
        )
    project = escape(report.project_name)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>ProdCheck · {project}</title><style>{CSS}</style></head>
<body>
<a class="skip-link" href="#report">Skip to report</a>
<header class="masthead"><div class="masthead-content page">
  <div class="identity"><span class="mark" aria-label="ProdCheck" role="img">PC</span><h1>{project}</h1></div>
  <fieldset class="theme-switch">
    <legend class="sr-only">Color theme</legend>
    <label><input class="sr-only" type="radio" name="theme" id="theme-auto" checked>Auto</label>
    <label><input class="sr-only" type="radio" name="theme" id="theme-light">Light</label>
    <label><input class="sr-only" type="radio" name="theme" id="theme-dark">Dark</label>
  </fieldset>
</div></header>
<main id="report" class="page">{content}</main>
{footer(report)}
</body></html>"""
