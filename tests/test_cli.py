import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from prodcheck import __version__
from prodcheck.cli import app
from prodcheck.fixes import make_edits
from prodcheck.scanner import scan_path

runner = CliRunner()


def cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "prodcheck.cli", *map(str, args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        timeout=15,
    )


def run(*args):
    return runner.invoke(app, list(map(str, args)))


@pytest.mark.parametrize("prefix", [(), ("scan",)])
def test_cli_implicit_and_explicit_scan(project, prefix):
    result = cli(*prefix, "--format", "json", cwd=project)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["files_scanned"] == 1 and data["findings"]


def test_cli_version():
    result = cli("--version")
    assert result.returncode == 0 and result.stdout.strip() == __version__


@pytest.mark.parametrize(
    "threshold,status", [(0, 0), (92, 0), (93, 0), (94, 1), (100, 1), (101, 2), (-1, 2)]
)
def test_threshold_exit(project, threshold, status):
    assert scan_path(project).report.score == 93
    result = run("scan", project, "--fail-under", threshold)
    assert result.exit_code == status


def test_empty_input_is_error(tmp_path):
    result = run("scan", tmp_path, "--format", "json")
    assert result.exit_code == 2
    assert "No supported source" in json.loads(result.stdout)["warnings"][0]


def test_missing_input_is_error(tmp_path):
    result = run("scan", tmp_path / "missing")
    assert result.exit_code == 2


@pytest.mark.parametrize("format_", ["json", "sarif", "html"])
def test_cli_explain_formats(project, format_):
    destination = project / "report"
    result = run(
        "scan", project, "--format", format_, "--output", destination, "--explain", "--provider", "mock"
    )
    assert result.exit_code == 0
    content = destination.read_text(encoding="utf-8")
    if format_ == "html":
        assert "Prioritized plan" in result.stdout
        assert "Prioritized plan" not in content
    elif format_ == "json":
        assert json.loads(content)["explanation"].startswith("1. PC001")
    else:
        assert json.loads(content)["runs"][0]["properties"]["explanation"].startswith("1. PC001")


def test_cli_default_html_filename(project):
    result = cli("--format", "html", cwd=project)
    assert result.returncode == 0 and (project / "prodcheck-report.html").is_file()


def test_demo_runs_offline_and_materializes_sample(tmp_path):
    start = time.monotonic()
    result = cli("demo", "--sample-dir", "sample", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert time.monotonic() - start < 10
    assert "64/100  |  Grade D" in result.stdout and "Deterministic plan" in result.stdout
    assert (tmp_path / "prodcheck-report.html").is_file()
    assert (tmp_path / "sample" / "assistant.py").is_file()
    assert (tmp_path / "sample" / "route.ts").is_file()


def test_demo_existing_sample_dir_protected(tmp_path):
    assert cli("demo", "--sample-dir", ".", cwd=tmp_path).returncode == 2
    assert not (tmp_path / "assistant.py").exists()


@pytest.mark.parametrize(
    "rule,parameter",
    [
        ("PC001", "timeout=30.0"),
        ("PC002", "max_retries=2"),
        ("PC003", "max_output_tokens=512"),
    ],
)
def test_python_patch_dry_write_and_idempotence(project, rule, parameter):
    path = project / "app.py"
    original = path.read_bytes()
    dry = run("fix", project, "--rule", rule)
    assert dry.exit_code == 0
    assert "+" in dry.stdout and parameter in dry.stdout
    assert path.read_bytes() == original
    done = run("fix", project, "--rule", rule, "--write")
    assert done.exit_code == 0 and parameter in path.read_text(encoding="utf-8")
    assert not any(f.rule_id == rule for f in scan_path(project).report.findings)
    again = run("fix", project, "--rule", rule, "--write")
    assert again.exit_code == 0 and "No safe edits" in again.stdout


@pytest.mark.parametrize(
    "rule,setting",
    [
        ("PC001", "abortSignal: AbortSignal.timeout(30000)"),
        ("PC002", "maxRetries: 2"),
        ("PC003", "maxOutputTokens: 512"),
    ],
)
def test_vercel_patch_is_idempotent(tmp_path, rule, setting):
    path = tmp_path / "app.ts"
    text = 'import { generateText } from "ai";\ngenerateText({model, prompt});\n'
    path.write_text(text, encoding="utf-8")
    result = run("fix", tmp_path, "--rule", rule, "--write")
    assert result.exit_code == 0
    assert path.read_text(encoding="utf-8") == text.replace("{model", "{" + setting + ", model")
    assert "No safe edits" in run("fix", tmp_path, "--rule", rule, "--write").stdout


def test_exact_diff(project):
    result = run("fix", project, "--rule", "PC001")
    assert result.exit_code == 0
    assert result.stdout.replace("\r\n", "\n") == (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " from openai import OpenAI\n"
        " client = OpenAI()\n"
        "-r = client.responses.create(model='snapshot', input='hello')\n"
        "+r = client.responses.create(timeout=30.0, model='snapshot', input='hello')\n"
    )


@pytest.mark.parametrize(
    "source,suffix",
    [
        ("from openai import OpenAI\nc = OpenAI()\nc.responses.create(**opts)\n", ".py"),
        (
            'from openai import OpenAI\nc = OpenAI()\nc.responses.create(input="hi", timeout=None)\n',
            ".py",
        ),
        ('import { generateText } from "ai"; generateText({ ...defaults, model });', ".ts"),
        ('import { generateText } from "ai"; generateText({ [key]: val, model });', ".ts"),
        ('import { generateText } from "ai"; generateText({ timeout: null, model });', ".ts"),
    ],
)
def test_ambiguous_args_leave_source_alone(tmp_path, source, suffix):
    path = tmp_path / ("app" + suffix)
    path.write_text(source, encoding="utf-8")
    result = run("fix", tmp_path, "--rule", "PC001", "--write")
    assert result.exit_code == 0 and "No safe edits" in result.stdout
    assert path.read_text(encoding="utf-8") == source


def test_python_crlf_bom_unicode_preserved(tmp_path):
    path = tmp_path / "app.py"
    before = (
        "\ufefffrom openai import OpenAI\r\nc = OpenAI()\r\n"
        'r = c.responses.create(\r\n    input="Привет",\r\n)\r\n'
    )
    path.write_bytes(before.encode("utf-8"))
    result = run("fix", path, "--rule", "PC001", "--write")
    assert result.exit_code == 0
    assert path.read_bytes() == before.replace("    input", "    timeout=30.0,\r\n    input").encode(
        "utf-8"
    )


def test_fix_does_not_replay_on_edited_file(project):
    (edit,) = make_edits(scan_path(project, collect_patches=True).sources, "PC001")
    edit.source.path.write_text("new source", encoding="utf-8")
    with pytest.raises(ValueError, match="changed"):
        edit.write()


def test_pc002_constructor_is_modified_once(project):
    path = project / "app.py"
    with path.open("a", encoding="utf-8") as handle:
        handle.write("c = client.responses.create(input='second call')\n")
    result = run("fix", project, "--rule", "PC002", "--write")
    assert result.exit_code == 0
    assert path.read_text(encoding="utf-8").count("max_retries=2") == 1


def test_patches_obey_inline_suppression(project):
    path = project / "app.py"
    with path.open("a", encoding="utf-8") as handle:
        handle.write("s = client.responses.create(input='new') # prodcheck: ignore PC001\n")
    result = run("fix", project, "--rule", "PC001")
    assert result.stdout.count("timeout=30.0") == 1
    assert "timeout=30.0, input='new'" not in result.stdout


def test_diff_masks_key(tmp_path):
    key = "sk-" + "fakevalue0123" * 3
    (tmp_path / "app.py").write_text(
        f'from openai import OpenAI\nclient = OpenAI(api_key="{key}")\nclient.responses.create()\n',
        encoding="utf-8",
    )
    result = run("fix", tmp_path, "--rule", "PC002")
    assert key not in result.stdout and "[REDACTED]" in result.stdout


def test_eval_starter_offline_and_never_overwrites(project):
    result = run("init-evals", project)
    assert result.exit_code == 0
    path = project / "promptfooconfig.yaml"
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert config["providers"] == ["echo"]
    assert config["tests"][0]["assert"][0]["type"] == "equals"
    assert run("init-evals", project).exit_code == 2


def test_action_helper_paths_and_threshold(project, tmp_path):
    nested = project / "sub folder"
    nested.mkdir()
    (project / "app.py").rename(nested / "app.py")
    outputs = tmp_path / "github-output"
    (project / "prodcheck-badge.svg").write_text("stale badge", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(Path(__file__).parents[1] / ".github" / "run_action.py")],
        env={
            **os.environ,
            "GITHUB_WORKSPACE": str(project),
            "RUNNER_TEMP": str(tmp_path),
            "PRODCHECK_SCAN_PATH": nested.name,
            "PRODCHECK_FAIL_UNDER": "100",
            "PRODCHECK_BADGE": "true",
            "GITHUB_OUTPUT": str(outputs),
        },
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    values = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
    assert values["exit-code"] == "1"
    assert values["badge-file"] == "prodcheck-badge.svg"
    assert "prodcheck | " in (project / values["badge-file"]).read_text(encoding="utf-8")
    payload = json.loads(Path(values["sarif-file"]).read_text(encoding="utf-8"))
    found = payload["runs"][0]["results"][0]
    assert found["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "sub%20folder/app.py"


@pytest.mark.parametrize(
    "filename",
    ["action.yml", ".github/workflows/ci.yml", ".pre-commit-config.yaml", ".pre-commit-hooks.yaml"],
)
def test_workflow_assets_parse(filename):
    assert yaml.safe_load((Path(__file__).parents[1] / filename).read_text(encoding="utf-8"))


def test_demo_does_not_open_sockets_or_launch_subprocesses(tmp_path, monkeypatch):
    import socket

    def forbidden(*args, **kwargs):
        raise AssertionError("The local demo must not connect or spawn a provider process")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    report = tmp_path / "report.html"
    result = run("demo", "--output", report)
    assert result.exit_code == 0, result.exception
    assert report.is_file()


@pytest.mark.parametrize(
    "ext,original,inline,added",
    [
        (
            ".py",
            "from openai import OpenAI\nclient = OpenAI()\nx = client.responses.create(\n    input='hello',\n)\n",
            "    input",
            "    timeout=30.0,",
        ),
        (
            ".ts",
            'import { generateText } from "ai";\nconst x = generateText({\n    prompt: "hello",\n});\n',
            "    prompt",
            "    abortSignal: AbortSignal.timeout(30000),",
        ),
    ],
)
@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b"\r"])
def test_codemod_preserves_physical_line_ends_in_preview_and_written_bytes(
    tmp_path,
    ext,
    original,
    inline,
    added,
    ending,
):
    source = tmp_path / ("app" + ext)
    before = original.encode().replace(b"\n", ending)
    source.write_bytes(before)
    preview = run("fix", source, "--rule", "PC001")
    assert preview.exit_code == 0
    assert preview.stdout_bytes.startswith(b"--- a/app" + ext.encode() + ending)
    assert b"+" + added.encode() + ending in preview.stdout_bytes
    assert source.read_bytes() == before
    result = run("fix", source, "--rule", "PC001", "--write")
    assert result.exit_code == 0
    assert source.read_bytes() == before.replace(
        inline.encode(), added.encode() + ending + inline.encode()
    )


@pytest.mark.parametrize(
    "ext,source,sentinel",
    [
        (
            ".py",
            b"from openai import OpenAI\r\nclient = OpenAI()\r\nx=client.responses.create(\n    input='Hi',\n)\r\n",
            b"timeout=30.0,\n",
        ),
        (
            ".ts",
            b'import { generateText } from "ai";\r\nconst x=generateText({\n    prompt: "Hi",\n});\r\n',
            b"abortSignal: AbortSignal.timeout(30000),\n",
        ),
    ],
)
def test_codemod_uses_local_ending_in_mixed_file(tmp_path, ext, source, sentinel):
    path = tmp_path / ("app" + ext)
    path.write_bytes(source)
    assert run("fix", path, "--rule", "PC001", "--write").exit_code == 0
    modified = path.read_bytes()
    assert sentinel in modified
    assert modified.count(b"\r\n") == source.count(b"\r\n")


@pytest.mark.parametrize("format_", ["text", "html", "json", "sarif"])
@pytest.mark.parametrize("has_ai_dependency", [False, True], ids=["plain-repo", "model-wrapper"])
def test_no_calls_output_never_grades_or_enforces_threshold(tmp_path, format_, has_ai_dependency):
    (tmp_path / "plain.py").write_text("x = 1", encoding="utf-8")
    if has_ai_dependency:
        (tmp_path / "package.json").write_text(
            '{"dependencies":{"@librechat/agents":"^4.2.27"}}', encoding="utf-8"
        )
    args = ["scan", tmp_path, "--format", format_, "--fail-under", "100"]
    output = tmp_path / "report.html"
    if format_ == "html":
        args += ["--output", output]
    result = run(*args)
    assert result.exit_code == 0
    if format_ == "html":
        content = output.read_text(encoding="utf-8")
    else:
        content = result.stdout
    ordinary = "No LLM calls found in 1 files"
    wrapper = (
        "No direct model calls found. This repo depends on @librechat/agents; "
        "calls made through them are not traced."
    )
    message = wrapper if has_ai_dependency else ordinary
    assert message in content
    assert (ordinary if has_ai_dependency else wrapper) not in content
    if format_ != "html":
        assert "OpenAI" in content and "claude -p" in content and "codex exec" in content
    else:
        assert "Detection patterns" not in content
    packages = ["@librechat/agents"] if has_ai_dependency else []
    if format_ == "json":
        data = json.loads(content)
        assert data["score"] is data["grade"] is None and data["categories"] == {}
        assert data["message"] == message and data.get("ai_dependencies", []) == packages
    elif format_ == "sarif":
        properties = json.loads(content)["runs"][0]["properties"]
        assert "score" not in properties and "grade" not in properties
        assert properties["message"] == message and properties.get("aiDependencies", []) == packages
    else:
        assert "Grade " not in content and "/100" not in content


def test_progress_stays_out_of_json_and_quiet_suppresses_it(project):
    result = run("scan", project, "--format", "json")
    assert json.loads(result.stdout)["files_scanned"] == 1
    assert "0/1" in result.stderr and "1/1" in result.stderr
    quiet = run("scan", project, "--format", "json", "--quiet")
    assert quiet.stdout == result.stdout and not quiet.stderr


def test_include_flags_pass_through_cli(project):
    (project / "tests").mkdir()
    (project / "examples").mkdir()
    (project / "tests" / "test_fixture.py").write_text("x = 1\n", encoding="utf-8")
    (project / "examples" / "sample.py").write_text("x = 1\n", encoding="utf-8")
    result = run("scan", project, "--format", "json", "--include-tests", "--include-examples")
    assert result.exit_code == 0
    assert json.loads(result.stdout)["files_scanned"] == 3
