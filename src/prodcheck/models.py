"""Scored findings and scan diagnostics."""

import re
import unicodedata
from collections import Counter, defaultdict
from datetime import UTC, datetime
from math import log2

from pydantic import BaseModel, Field

from .rules import CATEGORIES, RULES, WEIGHTS

CATEGORY_CAPS = {"high": 49, "medium": 89}
HIGH_OVERALL_CAP = 69

SECRET = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-(?:ant-api\d+-|proj-|svcacct-)?[A-Za-z0-9_-]{16,}"
    r"|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{30,}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}|(?:xox[baprs]-|hf_|pplx-|xai-)[A-Za-z0-9_-]{16,})"
)


# Keep redaction broad while requiring stronger evidence before reporting a credential.
KEY_PAYLOAD = re.compile(
    r"^(?P<prefix>sk-(?:ant-api\d+-|proj-|svcacct-|or-v1-)?|gh[pousr]_|github_pat_|AIza|"
    r"AKIA|ASIA|xox[baprs]-|hf_|pplx-|xai-)(?P<body>[A-Za-z0-9_-]+)$"
)
PLACEHOLDER = re.compile(
    r"(?i)(?:^|[-_])(?:not[-_]a|fake(?:key|token)?|dummy|test(?:key|token)?|example|"
    r"placeholder|eval|sample|my|your|here|replace[-_]me|should[-_]never|x{3,})(?:[-_]|$)"
)
DOC_FENCE = re.compile(
    r"(?ms)^[ \t]*['\"]?[ \t]*((?:\\?`){3,}|~{3,})[^\r\n]*\r?\n.*?^[ \t]*\1[ \t]*(?=\r?\n|$)"
)
CAMEL_WORD = re.compile(r"(?<=[a-z])(?=[A-Z][a-z])|(?<=[A-Z])(?=[A-Z][a-z])")
CAMEL_HINT = re.compile(r"(?:^|[-_])(?:my|your|sample|example|here|placeholder)(?:[-_]|$)", re.I)
KEY_MINIMUM = {"AIza": 35, "AKIA": 16, "ASIA": 16, "hf_": 30}


def has_secret(value: str) -> bool:
    for match in SECRET.finditer(DOC_FENCE.sub("", value)):
        candidate = KEY_PAYLOAD.fullmatch(match[0])
        if not candidate:
            continue
        prefix, payload = candidate.group("prefix", "body")
        significant = re.sub(r"[-_]", "", payload)
        minimum = KEY_MINIMUM.get(prefix, 36 if prefix.startswith("gh") else 32)
        if (
            len(significant) < minimum
            or PLACEHOLDER.search(payload)
            or payload.lower().endswith(("example", "placeholder", "keyhere", "tokenhere"))
            or CAMEL_HINT.search(CAMEL_WORD.sub("-", payload))
        ):
            continue
        if significant.isdigit() or re.search(
            r"0123456789|1234567890|9876543210|abcdefghijklmnopqrstuvwxyz", significant, re.I
        ):
            continue
        counts = Counter(significant)
        entropy = -sum((n / len(significant)) * log2(n / len(significant)) for n in counts.values())
        if entropy >= (3.0 if prefix in {"AKIA", "ASIA"} else 3.2):
            return True
    return False


def safe_text(value: str) -> str:
    """Redact key-like content and strip control characters from terminal-visible labels."""
    return "".join(
        ch if unicodedata.category(ch) not in {"Cc", "Cf", "Cs"} else "\ufffd"
        for ch in SECRET.sub("[REDACTED]", value)
    )


class Finding(BaseModel, frozen=True):
    id: str
    rule_id: str
    title: str
    severity: str
    category: str
    owasp: str
    why: str
    path: str
    line: int = Field(ge=1)
    fix: str


class FindingPreview(BaseModel):
    source_line: str = ""
    before: list[str] = Field(default_factory=list)
    after: list[str] = Field(default_factory=list)
    patch_lines: int = 0


class Report(BaseModel):
    score: int | None
    grade: str | None
    categories: dict[str, int]
    findings: list[Finding]
    files_scanned: int
    model_calls: int
    warnings: list[str]
    ai_dependencies: list[str] = Field(default_factory=list)
    passed_checks: list[str] = Field(default_factory=list, exclude=True)
    not_applicable_checks: list[str] = Field(default_factory=list, exclude=True)
    project_name: str = Field(default="Local scan", exclude=True)
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC), exclude=True)

    breakpoint_stages: set[str] = Field(default_factory=set, exclude=True)
    previews: dict[str, FindingPreview] = Field(default_factory=dict, exclude=True)

    @property
    def coverage_message(self) -> str:
        if self.ai_dependencies:
            packages = ", ".join(self.ai_dependencies)
            return (
                f"No direct model calls found. This repo depends on {packages}; "
                "calls made through them are not traced."
            )
        return f"No LLM calls found in {self.files_scanned} files"

    @property
    def severity_counts(self) -> Counter:
        return Counter(finding.severity for finding in self.findings)


def grade(score: int) -> str:
    return next(
        letter
        for minimum, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))
        if score >= minimum
    )


def score_report(
    findings: list[Finding],
    files_scanned: int,
    warnings: list[str],
    *,
    model_calls: int,
    ai_dependencies: list[str] | None = None,
) -> Report:
    if not model_calls:
        findings = [finding for finding in findings if finding.rule_id == "PC008"]
    penalties: dict[str, int] = defaultdict(int)
    caps: dict[str, int] = defaultdict(lambda: 100)
    for finding in findings:
        penalties[finding.category] += WEIGHTS[finding.severity]
        caps[finding.category] = min(caps[finding.category], CATEGORY_CAPS.get(finding.severity, 100))
    categories = (
        {name: max(0, min(100 - penalties[name], caps[name])) for name in CATEGORIES}
        if model_calls
        else {}
    )
    score = None
    if categories:
        count = len(categories)
        # Integer division with a half-step makes .5 round up.
        score = (sum(categories.values()) + count // 2) // count
        if any(finding.severity == "high" for finding in findings):
            score = min(score, HIGH_OVERALL_CAP)
    return Report(
        score=score,
        grade=grade(score) if score is not None else None,
        categories=categories,
        findings=findings,
        files_scanned=files_scanned,
        model_calls=model_calls,
        warnings=warnings,
        ai_dependencies=ai_dependencies or [],
    )


def make_finding(
    rule_id: str, path: str, line: int, language: str, *, transport: str = "sdk"
) -> Finding:
    rule = RULES[rule_id]
    fix = rule.fix(language)
    if rule_id == "PC001" and transport == "cli":
        fix = (
            "spawn(binary, argv, { timeout: 30000 });"
            if language == "javascript"
            else "subprocess.run(argv, input=prompt, timeout=30.0, check=True)"
        )
    if rule_id == "PC001" and transport == "http":
        fix = "await fetch(url, { ...options, signal: AbortSignal.timeout(30000) });"
    return Finding(
        id=f"{rule_id}:{path}:{line}",
        rule_id=rule_id,
        title=rule.title,
        severity=rule.severity,
        category=rule.category,
        owasp=rule.owasp,
        why=rule.why,
        path=path,
        line=line,
        fix=fix,
    )
