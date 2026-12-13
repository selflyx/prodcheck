import re

import pytest

from prodcheck.breakpoints import REQUEST_NODES, STAGE_NAMES, ranked_groups, ranked_pins, summary_line
from prodcheck.fixes import make_edits
from prodcheck.models import make_finding, score_report
from prodcheck.render import render_html, report_data, sarif
from prodcheck.scanner import scan_path
from prodcheck.source_text import source_lines

PLACEMENT = {
    "PC001": "model-call",
    "PC002": "model-call",
    "PC003": "model-call",
    "PC004": "read-output",
    "PC005": "read-output",
    "PC006": "prompt",
    "PC007": "read-output",
    "PC008": "operations",
    "PC009": "agent-loop",
    "PC010": "model-output",
    "PC011": "operations",
    "PC012": "operations",
    "PC013": "operations",
    "PC014": "model-call",
    "PC015": "retrieval",
}


def finding(rule, line=1, path="app.py"):
    return make_finding(rule, path, line, "python")


@pytest.mark.parametrize(("rule", "stage"), PLACEMENT.items())
def test_every_rule_maps_to_its_request_stage(rule, stage):
    report = score_report([finding(rule)], 1, [], model_calls=1)
    html = render_html(report).split('<section class="priority-section"')[0]
    diagram = html.split('<section class="diagram"')[1]
    assert f'data-rule="{rule}" data-stage="{stage}"' in diagram
    assert diagram.count('data-rule="') == 1
    assert STAGE_NAMES[stage] in diagram
    assert "data-rule" not in html.split('<section class="diagram"')[0]


def test_map_omits_undetected_optional_stages():
    empty = score_report([], 2, [], model_calls=1)
    html = render_html(empty)
    assert re.findall(r'data-node="([^"]+)"', html) == list(REQUEST_NODES)
    assert all(
        f'data-stage="{stage}"' not in html
        for stage in ("agent-loop", "tools", "retrieval", "operations")
    )
    assert "No breakpoints found in the scanned model path." in html
    assert "Fix these first" not in html


@pytest.mark.parametrize("requirements", [None, "openai>=2"])
def test_ungraded_does_not_draw_an_imagined_model_path(tmp_path, requirements):
    (tmp_path / "app.py").write_text("answer = 1\n", encoding="utf-8")
    if requirements:
        (tmp_path / "requirements.txt").write_text(requirements, encoding="utf-8")
    html = render_html(scan_path(tmp_path).report)
    assert 'id="map-title"' not in html
    assert ("No direct model calls found" if requirements else "No LLM calls found in 1 files") in html
    assert "data-score=" not in html


def test_ungraded_secret_is_retained_in_exports_without_a_map():
    report = score_report([finding("PC008")], 1, [], model_calls=0)
    html = render_html(report)
    assert 'id="map-title"' not in html
    assert not re.findall(r'data-node="([^"]+)"', html)
    assert report_data(report)["findings"][0]["rule_id"] == "PC008"


@pytest.mark.parametrize(
    ("suffix", "source"),
    [
        (
            "py",
            """
from openai import OpenAI
client = OpenAI(timeout=5, max_retries=2)
docs = search.similarity_search(query)
while remaining > 0:
    result = client.responses.create(input=docs[:3], tools=[lookup], max_output_tokens=120)
    remaining -= 1
""",
        ),
        (
            "ts",
            """
import { generateText } from "ai";
const documents = await index.similaritySearch(query);
const response = await generateText({
  model, prompt: documents.slice(0, 3), tools: { lookup }, stopWhen: stepCountIs(4),
  maxOutputTokens: 120, maxRetries: 2, abortSignal: AbortSignal.timeout(5000),
});
""",
        ),
    ],
)
def test_detected_agent_tools_and_retrieval_affect_applicability(tmp_path, suffix, source):
    file = tmp_path / f"app.{suffix}"
    file.write_text(source, encoding="utf-8")
    report = scan_path(file).report
    assert report.model_calls == 1
    assert not {"PC005", "PC009", "PC015"} & {item.rule_id for item in report.findings}
    html = render_html(report)
    assert {"agent-loop", "tools", "retrieval"} <= report.breakpoint_stages
    assert {"PC005", "PC009", "PC015"}.isdisjoint(report.not_applicable_checks)
    assert re.findall(r'data-node="([^"]+)"', html) == list(REQUEST_NODES)


def test_summary_is_derived_from_distinct_ranked_findings():
    items = [finding("PC001", 7), finding("PC001", 4), finding("PC006", 3), finding("PC004", 11)]
    pins = ranked_pins(score_report(items, 1, [], model_calls=1))
    assert summary_line(pins, graded=True) == (
        "Your app could break when a crafted user message changes the instructions, "
        "the model sends an unreadable reply, or the model is slow."
    )


def test_ranked_by_severity_then_number_of_distinct_affected_locations():
    items = [
        finding("PC001", 1),
        finding("PC001", 2),
        finding("PC001", 3),
        finding("PC004", 10, "api.py"),
        finding("PC006", 1),
        finding("PC004", 11, "worker.py"),
        finding("PC006", 1),
    ]
    report = score_report(items, 3, [], model_calls=3)
    pins = ranked_pins(report)
    assert [pin.finding.rule_id for pin in pins[:4]] == ["PC004", "PC004", "PC006", "PC006"]
    assert [pin.number for pin in pins] == list(range(1, 8))
    priorities = render_html(report).split('id="fix-first"')[1].split("</section>")[0]
    assert len(re.findall(r'id="priority-\d+"', priorities)) == 3
    assert "worker.py:11" not in priorities and "api.py:10" in priorities
    assert [sites[0].finding.rule_id for sites in ranked_groups(report)] == ["PC004", "PC006", "PC001"]
    html = render_html(report)
    audit = html.split('data-rule="PC004" data-sites="2"')[1].split("</details>")[0]
    assert "api.py:10" in audit and "worker.py:11" in audit
    assert html.count('data-rule="PC004" data-sites="2"') == 1


@pytest.mark.parametrize("rule", ["PC001", "PC002", "PC003"])
def test_before_after_matches_codemod_and_preserves_original_file(tmp_path, rule):
    file = tmp_path / "app.py"
    data = b'from openai import OpenAI\r\nclient = OpenAI()\r\nr = client.responses.create(\r\n    input="Hi",\r\n)\r\n'
    file.write_bytes(data)
    scan = scan_path(file, collect_patches=True)
    (finding_,) = [item for item in scan.report.findings if item.rule_id == rule]
    preview = scan.report.previews[finding_.id]
    (edit,) = make_edits(scan.sources, rule)
    assert preview.patch_lines == 1
    assert "\n".join(preview.before) in "\n".join(
        line.rstrip() for line in source_lines(edit.source.text)
    )
    assert "\n".join(preview.after) in "\n".join(line.rstrip() for line in source_lines(edit.updated))
    assert file.read_bytes() == data
    html = render_html(scan.report)
    assert "1-line fix" in html
    assert "Patch preview" in html
    assert "Show fix" in html


def test_previews_redacted_escaped_and_not_serialized(tmp_path):
    key = "sk-" + "4nrTuP9BoXCaQwfxYTG8SdjKH5rVW3"
    file = tmp_path / "app.py"
    file.write_text(
        f'from openai import OpenAI\nclient = OpenAI(api_key="{key}")\n'
        'client.responses.create(input="<b>")\n',
        encoding="utf-8",
    )
    report = scan_path(file).report
    without_previews = scan_path(file, collect_previews=False).report
    html = render_html(report)
    assert key not in html and "[REDACTED]" in html
    assert "&lt;b&gt;" in html
    assert report_data(report) == report_data(without_previews)
    assert sarif(report) == sarif(without_previews)
