"""Terminal and shareable report formats."""

import hashlib
import json
from html import escape
from urllib.parse import quote

import typer

from . import __version__
from .cli_patterns import DETECTION_PATTERNS
from .models import Report
from .rules import OWASP_URL, OWASP_YEAR, RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
COLOR = {"high": "red", "medium": "yellow", "low": "cyan"}


def render_text(report: Report) -> None:
    counts = report.severity_counts
    if report.score is None:
        typer.secho(report.coverage_message, bold=True)
        typer.echo("Detection patterns:")
        for pattern in DETECTION_PATTERNS:
            typer.echo(f"  {pattern}")
    else:
        color = "green" if report.score >= 80 else "yellow" if report.score >= 60 else "red"
        typer.secho(f"ProdCheck  |  {report.score:g}/100  |  Grade {report.grade}", fg=color, bold=True)
    typer.echo(
        f"{report.files_scanned} source files  •  {len(report.findings)} findings  "
        f"({counts['high']} high / {counts['medium']} medium / {counts['low']} low)"
    )
    for name, score in report.categories.items():
        typer.echo(f"  {name:12} [{'#' * (score // 10)}{'.' * (10 - score // 10)}] {score:>3}")
    if report.score is None and report.findings:
        typer.echo("Repository secret findings")
    for finding in report.findings:
        badge = typer.style(
            f"{finding.rule_id} {finding.severity.upper()}", fg=COLOR[finding.severity], bold=True
        )
        typer.echo(f"\n{badge}  {finding.path}:{finding.line}  ·  {finding.owasp}")
        typer.echo(f"  {finding.title}. {finding.why}")
        typer.echo("  Fix: " + finding.fix.replace("\n", "\n       "))
    for warning in report.warnings:
        typer.secho(f"Scan warning: {warning}", fg="yellow", err=True)


def report_data(report: Report) -> dict:
    data = report.model_dump(exclude={"ai_dependencies"})
    if not report.model_calls:
        data.update(message=report.coverage_message, detection_patterns=DETECTION_PATTERNS)
        if report.ai_dependencies:
            data["ai_dependencies"] = report.ai_dependencies
    return data


def render_json(report: Report) -> str:
    return json.dumps(report_data(report), indent=2, ensure_ascii=False)


def sarif(report: Report) -> dict:
    ids = list(RULES)
    descriptors = [
        {
            "id": rule.id,
            "name": rule.id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.why},
            "helpUri": OWASP_URL,
            "help": {
                "text": "Python:\n" + rule.python + "\n\nJavaScript / TypeScript:\n" + rule.javascript
            },
            "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
            "properties": {"tags": [rule.category.lower(), "owasp-" + rule.owasp.lower()]},
        }
        for rule in RULES.values()
    ]
    results = []
    for finding in report.findings:
        fingerprint = hashlib.sha256(
            f"{finding.rule_id}\0{finding.path}\0{finding.line}".encode()
        ).hexdigest()
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": ids.index(finding.rule_id),
                "level": SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title}. {finding.why}\nFix guidance:\n{finding.fix}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(finding.path, safe="/")},
                            "region": {"startLine": finding.line},
                        }
                    }
                ],
                "partialFingerprints": {"prodcheckLocation/v1": fingerprint},
                "properties": {"owasp": finding.owasp, "category": finding.category},
            }
        )
    properties = {
        "owaspEdition": OWASP_YEAR,
        "modelCalls": report.model_calls,
        "filesScanned": report.files_scanned,
    }
    if report.score is None:
        properties.update(message=report.coverage_message, detectionPatterns=list(DETECTION_PATTERNS))
        if report.ai_dependencies:
            properties["aiDependencies"] = report.ai_dependencies
    else:
        properties.update(score=report.score, grade=report.grade, categories=report.categories)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "ProdCheck", "version": __version__, "rules": descriptors}},
                "invocations": [
                    {
                        "executionSuccessful": bool(report.files_scanned),
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": warning}}
                            for warning in report.warnings
                        ],
                    }
                ],
                "results": results,
                "properties": properties,
            }
        ],
    }


def render_sarif(report: Report) -> str:
    return json.dumps(sarif(report), indent=2, ensure_ascii=True)


CSS = """
:root{color-scheme:dark;--bg:#111715;--card:#1a221e;--ink:#f5f7ee;--muted:#b8c6ba;--line:#35443b;
--lime:#c9f58a;--high:#ffb398;--medium:#f5d481;--low:#a3d7ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.5 system-ui,sans-serif}main{max-width:1160px;margin:auto;padding:36px 28px 70px}
header{display:flex;justify-content:space-between;align-items:baseline;gap:14px;
border-bottom:1px solid var(--line);padding-bottom:14px;margin-bottom:26px}
header strong{font-size:26px;letter-spacing:-.05em}header span,small,.why{color:var(--muted)}
h1{font-size:clamp(27px,5vw,44px);letter-spacing:-.05em;margin:0 0 24px;line-height:1.1}
h2{font-size:24px;margin:29px 0 12px}.grid{display:grid;grid-template-columns:1fr 1.5fr;gap:14px}
.card,details{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:21px}
.score{font-size:64px;color:var(--lime);font-weight:750;letter-spacing:-.065em;line-height:1.1}
.score small{font-size:22px;letter-spacing:0}.grade{font-weight:650;font-size:19px;margin:4px 0 8px}
.row{display:grid;grid-template-columns:105px 1fr 38px;align-items:center;gap:12px;margin:8px 0 11px}
.row span:last-child{text-align:right;font-variant-numeric:tabular-nums}
meter{appearance:none;width:100%;height:12px;background:var(--line);border-radius:20px}
meter::-webkit-meter-bar{background:var(--line);border:0;border-radius:20px}
meter::-webkit-meter-optimum-value{background:var(--lime);border-radius:20px}
meter::-moz-meter-bar{background:var(--lime);border-radius:20px}
details{margin-top:9px;padding:12px 15px}summary{cursor:pointer;overflow-wrap:anywhere}
.badge{font:700 13px ui-monospace,monospace;margin:0 10px 0 4px}.high{color:var(--high)}
.medium{color:var(--medium)}.low{color:var(--low)}.meta{color:var(--muted);margin-left:10px}
pre{background:var(--bg);padding:12px;border-radius:8px;overflow:auto;font-size:13px}
a{color:var(--lime)}footer{margin-top:28px;color:var(--muted)}ul{padding-left:22px}
@media(max-width:660px){main{padding:20px 16px}.grid{grid-template-columns:1fr}
.meta{display:block;margin-left:0}.score{font-size:56px}}
"""


def render_html(report: Report) -> str:
    bars = "".join(
        f'<div class="row"><span>{name}</span><meter aria-label="{name}" min="0" max="100" '
        f'value="{score}"></meter><span>{score}</span></div>'
        for name, score in report.categories.items()
    )
    findings = (
        "".join(
            f'<details><summary><span class="badge {finding.severity}">{finding.rule_id} '
            f"{finding.severity.upper()}</span>{escape(finding.title)}"
            f'<span class="meta">{escape(finding.path)}:{finding.line}</span></summary>'
            f'<p class="why">{escape(finding.why)} <a href="{OWASP_URL}">{finding.owasp}</a></p>'
            f"<pre><code>{escape(finding.fix)}</code></pre></details>"
            for finding in report.findings
        )
        or "<p>No findings in the analyzed source.</p>"
    )
    warnings = ""
    if report.warnings:
        warnings = (
            "<h2>Scan warnings</h2><ul>"
            + "".join(f"<li>{escape(warning)}</li>" for warning in report.warnings)
            + "</ul>"
        )
    if report.score is None:
        patterns = "".join(f"<li>{escape(item)}</li>" for item in DETECTION_PATTERNS)
        summary = (
            f'<section class="card" aria-label="Detection coverage"><strong>'
            f"{escape(report.coverage_message)}</strong><p>Detection patterns</p><ul>{patterns}</ul></section>"
        )
    else:
        summary = f"""<div class="grid"><section class="card" aria-label="Overall score">
<div class="score">{report.score:g}<small> / 100</small></div><div class="grade">Grade {report.grade}</div>
<small>{report.files_scanned} source files · {len(report.findings)} findings</small></section>
<section class="card" aria-label="Category scores">{bars}</section></div>"""
    counts = report.severity_counts
    finding_heading = (
        "Repository secret findings" if report.score is None and report.findings else "Findings"
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>ProdCheck report card</title><style>{CSS}</style></head><body><main>
<header><strong>ProdCheck</strong><span>Production readiness</span></header>
<h1>AI production report card</h1>
{summary}
<h2>{finding_heading}</h2><small>{counts["high"]} high · {counts["medium"]} medium · {counts["low"]} low</small>
{findings}{warnings}
<footer>Static readiness checks · OWASP LLM Top 10 {OWASP_YEAR} cross-references</footer></main></body></html>
"""
