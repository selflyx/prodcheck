import re
from datetime import UTC, datetime
from html.parser import HTMLParser

import pytest

from prodcheck.breakpoints import CHECKS
from prodcheck.models import make_finding, score_report
from prodcheck.render import render_html, report_data, sarif
from prodcheck.scanner import scan_path


class Tags(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def select(self, tag, css_class=None):
        return [
            attrs
            for name, attrs in self.tags
            if name == tag and (css_class is None or css_class in attrs.get("class", "").split())
        ]


def test_gauges_use_exact_scan_scores_and_link_to_each_category(tmp_path):
    (tmp_path / "app.py").write_text(
        'import openai\nclient = openai.OpenAI()\nclient.responses.create(input="Hello")\n',
        encoding="utf-8",
    )
    report = scan_path(tmp_path).report
    tags = Tags(render_html(report))
    gauges = tags.select("span", "gauge")
    assert len(gauges) == 9
    assert [int(attrs["data-score"]) for attrs in tags.select("span", "gauge-section")] == list(
        report.categories.values()
    )
    values = {gauge["data-category"]: int(gauge["data-score"]) for gauge in gauges}
    assert values == {"Overall score": report.score, **report.categories}
    assert len(tags.select("circle", "animated")) == 1
    assert [attrs["href"] for attrs in tags.select("a", "category-link")] == [
        "#" + category.lower() for category in report.categories
    ]
    assert [attrs["id"] for attrs in tags.select("section", "category")] == [
        category.lower() for category in report.categories
    ]


@pytest.mark.parametrize(
    "value, band",
    [
        (0, "red"),
        (49, "red"),
        (50, "orange"),
        (89, "orange"),
        (90, "green"),
        (100, "green"),
    ],
)
def test_gauge_color_band_and_arc_use_the_whole_score(value, band):
    report = score_report([], 1, [], model_calls=1).model_copy(
        update={
            "score": value,
            "categories": {"Reliability": value, "Security": value, "Cost": value, "Quality": value},
        }
    )
    tags = Tags(render_html(report))
    for gauge in tags.select("span", "gauge"):
        assert f"band-{band}" in gauge["class"].split()
        assert int(gauge["data-score"]) == value
    arcs = tags.select("circle", "gauge-arc")
    assert len(arcs) == (9 if value else 0)
    assert {int(arc["stroke-dasharray"].split()[0]) for arc in arcs} == ({value} if value else set())


def test_high_finding_scores_are_capped_and_disclosed_in_the_gauges():
    finding = make_finding("PC007", "api/ask.py", 33, "python")
    html = render_html(score_report([finding], 1, [], model_calls=1))
    gauges = {attrs["data-category"]: attrs for attrs in Tags(html).select("span", "gauge")}
    assert gauges["Overall score"]["data-score"] == "69"
    assert gauges["Security"]["data-score"] == "49"
    assert "band-red" in gauges["Security"]["class"].split()
    assert "Grade D" in html
    assert "High findings cap the overall score at 69." in html


@pytest.mark.parametrize("dependencies", [[], ["@librechat/agents", "openai"]])
def test_ungraded_html_has_coverage_and_no_gauges_or_pass_claims(dependencies):
    secret = make_finding("PC008", "settings.py", 4, "python")
    report = score_report([secret], 2, [], model_calls=0, ai_dependencies=dependencies)
    html = render_html(report)
    tags = Tags(html)
    assert report.coverage_message in html
    assert "Detection patterns" not in html and "Repository secret findings" not in html
    assert not tags.select("section", "category") and not tags.select("details", "audit")
    assert report_data(report)["findings"][0]["rule_id"] == "PC008"
    assert not tags.select("span", "gauge") and not tags.select("meter")
    assert "Grade " not in html and "Passed checks" not in html


def test_each_finding_has_a_native_expandable_summary_and_fix():
    items = [
        make_finding("PC001", "api/ask.py", 32, "python"),
        make_finding("PC006", "api/ask.py", 33, "python"),
    ]
    html = render_html(score_report(items, 1, [], model_calls=1))
    tags = Tags(html)
    assert len(tags.select("details", "audit")) == 2
    assert (
        len([attrs for attrs in tags.select("summary") if attrs.get("id", "").startswith("finding-")])
        == 2
    )
    assert len(tags.select("details", "priority")) == 2
    assert all("open" not in attrs for attrs in tags.select("details", "priority"))
    assert all("open" not in attrs for attrs in tags.select("details", "audit"))
    assert {attrs["data-severity"] for attrs in tags.select("details", "audit")} == {"high", "medium"}
    assert {attrs["href"] for attrs in tags.select("a", "pin")} == {"#finding-1", "#finding-2"}
    rows = re.findall(r'<summary class="audit-row".*?</summary>', html, flags=re.S)
    assert len(rows) == 2
    assert all("audit-impact" in row and "severity-icon" in row for row in rows)
    assert all("PC00" not in row and "<pre" not in row for row in rows)
    for item in items:
        assert CHECKS[item.rule_id].title in html and CHECKS[item.rule_id].risk in html
        assert item.owasp in html
        assert f"{item.path}:{item.line}" in html
    assert "Show fix" in html and len(tags.select("pre")) == 8
    assert not tags.select("script")


def test_passed_checks_only_use_positive_scan_evidence(tmp_path):
    (tmp_path / "app.py").write_text(
        "from openai import OpenAI\n"
        "client = OpenAI(timeout=30.0, max_retries=2)\n"
        'client.responses.create(input="Hello", max_output_tokens=512)\n',
        encoding="utf-8",
    )
    (tmp_path / "test_model.py").write_text("assert True\n", encoding="utf-8")
    report = scan_path(tmp_path).report
    html = render_html(report)
    groups = Tags(html).select("details", "passed")
    assert len(groups) == 4 and all("open" not in group for group in groups)
    passed_html = "".join(re.findall(r'<details class="check-group passed">.*?</details>', html, re.S))
    assert "Passed checks" in passed_html
    assert report.passed_checks == ["PC001", "PC002", "PC003", "PC008", "PC011"]
    assert all(rule_id in passed_html for rule_id in report.passed_checks)
    assert "PC006" not in passed_html and "PC009" not in passed_html
    assert "passed_checks" not in report_data(report)
    assert "passed_checks" not in sarif(report)["runs"][0]["properties"]


def test_opaque_settings_and_suppressed_or_disabled_hits_do_not_pass(tmp_path):
    (tmp_path / "app.py").write_text(
        "from openai import OpenAI\n"
        "client = OpenAI()\n"
        "client.responses.create(**get_options())\n"
        'client.responses.create(input="Hi")  # prodcheck: ignore PC001\n'
        'client.responses.create(timeout=12, input="Hi")\n',
        encoding="utf-8",
    )
    (tmp_path / "prodcheck.toml").write_text('disable = ["PC008"]\n', encoding="utf-8")
    report = scan_path(tmp_path).report
    assert not {"PC001", "PC002", "PC003", "PC008"} & set(report.passed_checks)
    assert "PC001" not in {finding.rule_id for finding in report.findings}


def test_page_has_only_the_requested_regions_in_order():
    report = score_report([make_finding("PC001", "app.py", 1, "python")], 2, [], model_calls=1)
    html = render_html(report)
    elements = Tags(html).tags
    keys = [
        attrs.get("id") or attrs.get("class")
        for tag, attrs in elements
        if tag in {"header", "section", "footer"} or attrs.get("id") == "summary"
    ]
    assert keys == [
        "masthead",
        "scores",
        "summary",
        "diagram",
        "priority-section",
        "reliability",
        "security",
        "cost",
        "quality",
        "run-info page",
    ]


def test_not_applicable_groups_count_only_checks_without_recognized_context(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("from openai import OpenAI\nOpenAI().responses.create(input='Hi')\n", encoding="utf-8")
    report = scan_path(f).report
    assert report.not_applicable_checks == ["PC004", "PC005", "PC009", "PC010", "PC013", "PC015"]
    html = render_html(report)
    groups = Tags(html).select("details", "not-applicable")
    assert len(groups) == 4 and all("open" not in group for group in groups)
    assert html.count("Not applicable (1)") == 2
    assert html.count("Not applicable (2)") == 2
    assert "not_applicable_checks" not in report_data(report)
    props = sarif(report)["runs"][0]["properties"]
    assert "not_applicable_checks" not in props


def test_handled_model_json_is_applicable_even_without_a_finding(tmp_path):
    f = tmp_path / "app.py"
    f.write_text(
        "import json\nfrom openai import OpenAI\n"
        "response = OpenAI().responses.create(input='Hi')\n"
        "try:\n"
        "    result = json.loads(response.output_text)\n"
        "except ValueError:\n"
        "    result = {}\n",
        encoding="utf-8",
    )
    report = scan_path(f).report
    assert "PC004" not in {finding.rule_id for finding in report.findings}
    assert "PC004" not in report.not_applicable_checks


def test_footer_records_utc_project_counts_and_package_version():
    from prodcheck import __version__

    stamp = datetime(2026, 12, 13, 15, 26, 10, tzinfo=UTC)
    report = score_report([], 27, [], model_calls=3).model_copy(
        update={"project_name": "<Demo>", "scanned_at": stamp}
    )
    html = render_html(report)
    assert "<h1>&lt;Demo&gt;</h1>" in html
    assert 'datetime="2026-12-13T15:26:10Z"' in html
    assert "Scanned at" in html and "2026-12-13 15:26 UTC" in html
    assert "27 files scanned" in html and "3 model calls found" in html
    assert f"ProdCheck {__version__}" in html
    assert '<a href="https://selflyx.com">Built by Selflyx</a>' in html
    assert {"project_name", "scanned_at"}.isdisjoint(report_data(report))
