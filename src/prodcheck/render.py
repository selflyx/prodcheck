"""Terminal and shareable report formats."""

import hashlib
import json
from urllib.parse import quote

import typer

from .cli_patterns import DETECTION_PATTERNS
from .html_report import render_html as render_html
from .html_report import score_band
from .models import Report
from .rules import OWASP_URL, OWASP_YEAR, RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# The report redesign preserves the scan rules and their existing SARIF driver version.
SARIF_ANALYZER_VERSION = "0.1.0"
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
        band = score_band(report.score)
        color = "yellow" if band == "orange" else band
        typer.secho(f"ProdCheck  |  {report.score}/100  |  Grade {report.grade}", fg=color, bold=True)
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
                "tool": {"driver": {"name": "ProdCheck", "version": SARIF_ANALYZER_VERSION, "rules": descriptors}},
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
