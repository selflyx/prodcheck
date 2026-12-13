import json
import os
from pathlib import Path

import pytest
from conftest import synthetic_credential
from jsonschema import Draft7Validator, validators

from prodcheck.models import grade, make_finding, safe_text, score_report
from prodcheck.render import render_html, sarif
from prodcheck.rules import RULES
from prodcheck.scanner import MAX_BYTES, scan_path


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def ids(report):
    return {finding.rule_id for finding in report.findings}


def test_missing_evals_on_model_repo(project):
    report = scan_path(project).report
    finding = next(item for item in report.findings if item.rule_id == "PC011")
    assert finding.path == "app.py"
    assert finding.line == 3


@pytest.mark.parametrize(
    "filename",
    [
        "evals/cases.jsonl",
        "test_prompt.py",
        "promptfooconfig.yaml",
        "checks/answer.model.spec.ts",
        "test_agent.py",
    ],
)
def test_recognized_evals(project, filename):
    write(project / filename, "")
    assert "PC011" not in ids(scan_path(project).report)


def test_generic_test_is_not_model_eval(project):
    write(project / "tests/test_math.py", "assert 1 + 1 == 2")
    assert "PC011" in ids(scan_path(project).report)


def test_eval_file_obeys_ignore_config(project):
    write(project / "evals/cases.yaml", "")
    write(project / "prodcheck.toml", 'ignore = ["evals"]')
    assert "PC011" in ids(scan_path(project).report)


def test_no_repo_eval_warning_for_single_file(project):
    assert "PC011" not in ids(scan_path(project / "app.py").report)


def test_no_repo_eval_warning_without_model_call(tmp_path):
    write(tmp_path / "app.py", "print('Hello')")
    assert scan_path(tmp_path).report.findings == []


def test_disabled_rules(project):
    write(project / "prodcheck.toml", 'disable = ["PC001", "PC011"]')
    found = ids(scan_path(project).report)
    assert not {"PC001", "PC011"} & found
    assert "PC003" in found


def test_ignored_globs(project):
    write(project / "subfolder" / "route.ts", 'import {generateText} from "ai"; generateText({});')
    write(project / "tests" / "test_stub.py", "x = True")
    write(project / "prodcheck.toml", 'ignore = ["**/route.ts", "tests"]')
    assert scan_path(project).report.files_scanned == 1


@pytest.mark.parametrize(
    "value", ['disable=["wrong"]', 'ignore="app.py"', "disable = [", "other = true"]
)
def test_invalid_config(project, value):
    write(project / "prodcheck.toml", value)
    with pytest.raises(ValueError, match="Invalid prodcheck"):
        scan_path(project)


def test_inline_comments(project):
    path = project / "app.py"
    write(path, path.read_text().rstrip() + " # prodcheck: ignore PC001,PC002\n")
    found = ids(scan_path(project).report)
    assert not {"PC001", "PC002"} & found
    assert "PC003" in found


def test_inline_js_block_comment(project):
    write(
        project / "route.ts",
        'import { generateText } from "ai";\n'
        "const result = generateText({}); /* prodcheck: ignore PC001 */",
    )
    findings = scan_path(project).report.findings
    assert not any(item.path == "route.ts" and item.rule_id == "PC001" for item in findings)
    assert any(item.path == "route.ts" and item.rule_id == "PC002" for item in findings)


def test_quotes_do_not_suppress_findings(project):
    path = project / "app.py"
    write(
        path,
        "from openai import OpenAI\nclient = OpenAI()\n"
        'client.responses.create(input="prodcheck: ignore PC001")\n',
    )
    assert "PC001" in ids(scan_path(project).report)


def test_skip_standard_vendor_directories(project):
    for directory in (".git", "node_modules", ".venv", "dist"):
        write(project / directory / "bad.py", "x =")
    assert scan_path(project).report.warnings == []


def test_parse_error_does_not_echo_source(project):
    write(project / "invalid.py", 'data = "DONT_EXPORT" +')
    r = scan_path(project).report
    assert r.files_scanned == 1 and "invalid.py" in r.warnings[0]
    assert "DONT_EXPORT" not in r.warnings[0]


def test_oversized_source(project):
    write(project / "big.py", "#" * (MAX_BYTES + 1))
    assert "512 KiB" in scan_path(project).report.warnings[0]


def test_invalid_utf8(project):
    (project / "bad.py").write_bytes(b"\xff")
    assert "UTF-8" in scan_path(project).report.warnings[0]


def test_links_not_followed(project):
    link = project / "linked.py"
    try:
        link.symlink_to(project / "app.py")
    except OSError:
        pytest.skip("The current account cannot create symlinks")
    assert scan_path(project).report.files_scanned == 1
    with pytest.raises(ValueError, match="real"):
        scan_path(link)


@pytest.mark.parametrize(
    "score,letter",
    [
        (100, "A"),
        (90, "A"),
        (89, "B"),
        (80, "B"),
        (79, "C"),
        (70, "C"),
        (69, "D"),
        (60, "D"),
        (59, "F"),
        (0, "F"),
    ],
)
def test_grade_boundaries(score, letter):
    assert grade(score) == letter


def test_severity_caps_apply_to_categories_and_overall():
    items = [make_finding(rule, "app.py", 1, "python") for rule in ("PC001", "PC007", "PC011")]
    report = score_report(items, 1, [], model_calls=1)
    assert (report.score, report.grade) == (69, "D")
    assert report.categories == {"Reliability": 89, "Security": 49, "Cost": 100, "Quality": 98}


@pytest.mark.parametrize(
    ("high_count", "medium_count", "cost"),
    [(0, 1, 89), (0, 3, 85), (1, 1, 49), (6, 1, 35)],
)
def test_category_caps_preserve_lower_penalty_scores(high_count, medium_count, cost):
    rules = ["PC009"] * high_count + ["PC003"] * medium_count
    items = [make_finding(rule, "app.py", line, "python") for line, rule in enumerate(rules, 1)]
    report = score_report(items, 1, [], model_calls=1)
    assert report.categories["Cost"] == cost


@pytest.mark.parametrize(
    ("rules", "score", "letter"),
    [
        (["PC001"], 97, "A"),  # 97.25 rounds down.
        (["PC001", "PC011"], 97, "A"),  # 96.75 rounds up.
        (["PC011"] * 3, 99, "A"),  # 98.5 rounds up.
        (["PC011"] * 21, 90, "A"),  # 89.5 rounds up before grading.
        (["PC007", "PC004", "PC009"], 62, "D"),  # The overall cap does not raise the score.
    ],
)
def test_overall_score_rounds_before_grading(rules, score, letter):
    items = [make_finding(rule, "app.py", line, "python") for line, rule in enumerate(rules, 1)]
    report = score_report(items, 1, [], model_calls=1)
    assert (report.score, report.grade) == (score, letter)
    assert type(report.score) is int


def test_no_findings_scores_100_for_a_graded_scan():
    report = score_report([], 1, [], model_calls=1)
    assert (report.score, report.grade) == (100, "A")
    assert len(report.categories) == 4 and set(report.categories.values()) == {100}


def test_score_cannot_go_negative():
    items = [make_finding("PC007", "app.py", line, "python") for line in range(1, 20)]
    report = score_report(items, 1, [], model_calls=1)
    assert report.score == 69 and report.categories["Security"] == 0


def test_sarif_code_scanning_contract(project):
    doc = sarif(scan_path(project).report)
    contract = {
        "type": "object",
        "required": ["version", "runs", "$schema"],
        "properties": {
            "version": {"const": "2.1.0"},
            "runs": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "required": ["tool", "results"],
                    "properties": {
                        "tool": {
                            "type": "object",
                            "required": ["driver"],
                            "properties": {"driver": {"type": "object", "required": ["name", "rules"]}},
                        },
                        "results": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["ruleId", "ruleIndex", "message", "level", "locations"],
                                "properties": {
                                    "ruleId": {"pattern": "^PC[0-9]{3}$"},
                                    "level": {"enum": ["error", "warning", "note"]},
                                    "locations": {"minItems": 1},
                                },
                            },
                        },
                    },
                },
            },
        },
    }
    Draft7Validator(contract).validate(doc)
    (run,) = doc["runs"]
    descriptors = run["tool"]["driver"]["rules"]
    assert len(descriptors) == len(RULES)
    for result in run["results"]:
        assert descriptors[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 3


def test_optional_full_oasis_schema_validation(project):
    schema_path = os.environ.get("PRODCHECK_SARIF_SCHEMA")
    if not schema_path:
        pytest.skip(
            "Set PRODCHECK_SARIF_SCHEMA to the upstream SARIF schema for a full conformance check"
        )
    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    validator = validators.validator_for(schema)
    validator.check_schema(schema)
    validator(schema).validate(sarif(scan_path(project).report))
    validator(schema).validate(sarif(score_report([], 0, ["No sources found."], model_calls=0)))


def test_sarif_encodes_relative_uri_and_consistent_fingerprints():
    item = make_finding("PC007", "app #1/test.py", 22, "python")
    report = score_report([item], 1, [], model_calls=1)
    (result,) = sarif(report)["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app%20%231/test.py"
    assert result == sarif(report)["runs"][0]["results"][0]


def test_html_offline_escape_card():
    item = make_finding("PC007", "<img src=x>.py", 3, "python")
    report = score_report([item], 1, ["<script>alert(1)</script>"], model_calls=1)
    html = render_html(report)
    assert "<img src=x>" not in html and "&lt;img src=x&gt;" in html
    assert "<script>" not in html
    assert "default-src 'none'" in html
    assert "<meter " in html and "69<small>" in html
    assert item.owasp in html and "<code>" in html


def test_masking_applies_to_filenames_and_key_literals(tmp_path):
    secret = synthetic_credential()
    write(tmp_path / f"{secret}.py", f"token = '{secret}'")
    report = scan_path(tmp_path).report
    assert ids(report) == {"PC008"}
    assert secret not in report.model_dump_json()
    assert "[REDACTED]" in report.model_dump_json()
    assert secret not in render_html(report)


def test_terminal_control_characters_removed():
    assert safe_text("odd\x1b\n\u202efile") == "odd\ufffd\ufffd\ufffdfile"


def test_configurable_size_cap_and_progress(tmp_path):
    write(tmp_path / "prodcheck.toml", "max_file_bytes = 24")
    write(tmp_path / "small.ts", "export const answer=42;")
    write(tmp_path / "oversized.py", "#" + "x" * 24)
    samples = []
    report = scan_path(tmp_path, progress=lambda done, total: samples.append((done, total))).report
    assert samples == [(0, 2), (1, 2), (2, 2)]
    assert report.files_scanned == 1
    assert "24 bytes" in report.warnings[0]
    assert report.score is None


def test_workload_with_250_sources_stays_under_30_seconds(tmp_path):
    import time

    branch = "\n".join(
        f"const value{i} = Array.from([{'[0]' if i == 0 else (f'value{i - 1}, ' * 8)}]);"
        for i in range(22)
    )
    for i in range(249):
        write(tmp_path / f"worker_{i:03}.ts", branch + "\nrender(value21);")
    write(tmp_path / "model.py", "import subprocess\nsubprocess.run(['codex', 'exec', '-'])")
    start = time.monotonic()
    result = scan_path(tmp_path).report
    assert result.files_scanned == 250 and result.model_calls == 1
    assert time.monotonic() - start < 30


def test_cli_via_imported_builder_marks_model_call_with_async_wait(tmp_path):
    write(
        tmp_path / "pkg" / "command.py",
        """import shutil
def binary():
    return shutil.which("claude")
def assemble(executable):
    options = [executable, "-p"]
    return options
""",
    )
    write(
        tmp_path / "main.py",
        """import asyncio
from pkg import command
async def ask():
    args = command.assemble(command.binary())
    proc = await asyncio.create_subprocess_exec(*args)
    return await asyncio.wait_for(proc.communicate(), timeout=20)
""",
    )
    report = scan_path(tmp_path).report
    assert report.model_calls == 1
    assert "PC001" not in ids(report)


def test_synthetic_keys_stay_quiet_even_when_tests_are_included(tmp_path):
    fake = "sk-not-a-real-key-" + synthetic_credential("")
    candidate = synthetic_credential()
    write(tmp_path / "tests" / "test_api.py", f'a = "{fake}"\nb = "{candidate}"\n')
    write(tmp_path / "app.py", f'a = "{fake}"\n')
    assert not scan_path(tmp_path).report.findings
    report = scan_path(tmp_path, include_tests=True).report
    assert {(item.path, item.line) for item in report.findings} == {("tests/test_api.py", 2)}
    assert report.score is None


@pytest.mark.parametrize("target", [".", "runtime", "runtime/brain.py"])
@pytest.mark.parametrize("import_", ["from runtime import commands", "from . import commands"])
def test_cli_helper_resolves_from_checkout_package_and_single_file(tmp_path, target, import_):
    write(tmp_path / "runtime" / "__init__.py", "")
    write(
        tmp_path / "runtime" / "commands.py",
        """from shutil import which as on_path
def path_and_metadata():
    return on_path("claude"), "local"
def find():
    executable, _ = path_and_metadata()
    return executable
def assemble(program, prompt):
    cmd = [program]
    cmd.append("-p")
    cmd += [prompt]
    return cmd
""",
    )
    write(
        tmp_path / "runtime" / "brain.py",
        f"""import asyncio
{import_}
async def ask(prompt):
    candidate = await asyncio.to_thread(commands.find)
    args = commands.assemble(candidate, prompt)
    child = await asyncio.create_subprocess_exec(*args)
    return await asyncio.wait_for(child.communicate(), timeout=12)
""",
    )
    report = scan_path(tmp_path / target).report
    assert report.model_calls == 1 and report.grade is not None
    assert report.files_scanned == (1 if target.endswith(".py") else 3)
    assert "PC001" not in ids(report)


def test_cli_helper_is_ignored_when_project_excludes_it(tmp_path):
    write(tmp_path / "prodcheck.toml", 'ignore = ["commands.py"]')
    write(tmp_path / "commands.py", "def build():\n    return ['codex', 'exec', '-']\n")
    write(
        tmp_path / "main.py", "import subprocess\nfrom commands import build\nsubprocess.run(build())\n"
    )
    report = scan_path(tmp_path).report
    assert report.files_scanned == 1 and report.model_calls == 0


@pytest.mark.parametrize(
    ("include_tests", "include_examples", "count"),
    [
        (False, False, 1),
        (True, False, 6),
        (False, True, 3),
        (True, True, 9),
    ],
)
def test_source_scopes_are_opt_in(tmp_path, include_tests, include_examples, count):
    source = "from openai import OpenAI\nOpenAI().responses.create(input='hi')"
    paths = [
        "src/app.py",
        "tests/unit/check.py",
        "src/test_service.py",
        "src/flow.test.ts",
        "src/flow.spec.ts",
        "fixtures/reply.py",
        "examples/sample.py",
        "docs/guide.py",
        "examples/tests/test_sample.py",
    ]
    for path in paths:
        write(tmp_path / path, source if path.endswith(".py") else "const value = 1;")
    result = scan_path(tmp_path, include_tests=include_tests, include_examples=include_examples).report
    assert result.files_scanned == count


def test_no_model_call_hides_only_model_scoped_findings(tmp_path):
    write(
        tmp_path / "app.py",
        "from langchain_core.messages import SystemMessage\n"
        f'x = SystemMessage(content=req.body)\nkey = "{synthetic_credential()}"',
    )
    report = scan_path(tmp_path).report
    assert report.model_calls == 0 and report.grade is None
    assert ids(report) == {"PC008"}


def test_model_eval_assets_count_even_when_test_source_is_skipped(project):
    write(project / "tests" / "test_prompt.py", "assert True")
    report = scan_path(project).report
    assert report.files_scanned == 1
    assert "PC011" not in ids(report)
