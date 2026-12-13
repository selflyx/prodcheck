import json

from prodcheck.render import report_data
from prodcheck.scanner import scan_path


def write(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_discovers_and_deduplicates_dependencies_in_nested_npm_workspaces(tmp_path):
    write(tmp_path, "app.ts", "const result = await agent.submit(prompt);")
    write(tmp_path, "package.json", '{"workspaces":["packages/*"],"dependencies":{"lodash":"*"}}')
    write(
        tmp_path,
        "packages/api/package.json",
        json.dumps(
            {
                "dependencies": {
                    "@librechat/agents": "workspace:*",
                    "@private/llm": "file:../llm",
                    "@langchain/langgraph": "^1",
                    "openai": "^6",
                    "unrelated-agents": "1",
                },
                "optionalDependencies": {"ai": "^6"},
                "devDependencies": {"@langchain/core": "^1"},
                "peerDependencies": {"llamaindex": "^3"},
            }
        ),
    )
    write(
        tmp_path,
        "packages/client/package.json",
        '{"dependencies":{"anthropic-client":"npm:@anthropic-ai/sdk@^1","openai":"*","bad":"npm:"}}',
    )
    report = scan_path(tmp_path).report
    assert report.files_scanned == 1 and report.model_calls == 0
    assert report.score is report.grade is None and report.findings == []
    assert report.ai_dependencies == [
        "@anthropic-ai/sdk",
        "@langchain/core",
        "@langchain/langgraph",
        "@librechat/agents",
        "@private/llm",
        "ai",
        "llamaindex",
        "openai",
    ]


def test_reads_python_dependency_sections_and_requirements_files(tmp_path):
    write(tmp_path, "plain.py", "count = 1")
    write(
        tmp_path,
        "pyproject.toml",
        """
        [project]
        dependencies = ["LangChain_Core>=1; python_version >= '3.11'", "Flask"]

        [project.optional-dependencies]
        providers = ["OpenAI[realtime]>=1"]

        [dependency-groups]
        local = ["pydantic_ai", {include-group = "checks"}]
        checks = ["ruff"]

        [tool.poetry.dependencies]
        python = "^3.11"
        google-genai = "*"

        [tool.poetry.group.agents.dependencies]
        crewai = {version = ">=1"}
        """,
    )
    write(
        tmp_path,
        "infra/requirements-prod.txt",
        "# anthropic\n"
        "-r requirements-other.txt\n"
        "LiteLLM[proxy]>=1 # required by the gateway\n"
        "langchain-core>=1\n"
        "llama_index_core==0.15 \\\n"
        "    --hash=sha256:1234\n"
        "simpleai==1\n"
        "openai @ https://example.invalid/path/not-fetched.zip\n",
    )
    report = scan_path(tmp_path).report
    assert report.ai_dependencies == [
        "crewai",
        "google-genai",
        "langchain-core",
        "litellm",
        "llama-index-core",
        "openai",
        "pydantic-ai",
    ]
    assert report.model_calls == 0 and report.grade is None
    assert not report.warnings


def test_unrelated_dependencies_keep_plain_message(tmp_path):
    write(tmp_path, "plain.py", "count = 1")
    write(tmp_path, "package.json", '{"name":"@app/agents","dependencies":{"react":"*"}}')
    write(tmp_path, "requirements.txt", "numpy\n# openai\n")
    write(tmp_path, "node_modules/dependency/package.json", '{"dependencies":{"openai":"*"}}')
    report = scan_path(tmp_path).report
    assert report.ai_dependencies == []
    assert report.coverage_message == "No LLM calls found in 1 files"


def test_direct_detection_takes_precedence_over_manifest_fallback(project):
    write(project, "package.json", '{"dependencies":{"@librechat/agents":"*"}}')
    report = scan_path(project).report
    assert report.model_calls == 1 and report.grade is not None
    assert "message" not in report_data(report)


def test_malformed_overlimit_and_ignored_manifests_do_not_hide_valid_ones(tmp_path):
    write(tmp_path, "plain.py", "count = 1")
    write(tmp_path, "prodcheck.toml", 'max_file_bytes = 100\nignore = ["ignored"]')
    write(tmp_path, "package.json", "invalid")
    write(tmp_path, "oversize/package.json", '{"dependencies":{"langchain":"*"}}' + " " * 100)
    write(tmp_path, "ignored/package.json", '{"dependencies":{"openai":"*"}}')
    write(tmp_path, "requirements.txt", "litellm>=1")
    report = scan_path(tmp_path).report
    assert report.ai_dependencies == ["litellm"]
    assert len(report.warnings) == 2
    assert any(
        "Dependency manifest could not be read or parsed" in warning for warning in report.warnings
    )
    assert any("Dependency manifest exceeds" in warning for warning in report.warnings)


def test_scanning_single_source_reads_manifest_in_its_directory(tmp_path):
    source = write(tmp_path, "app.ts", "const state = 1;")
    write(tmp_path, "package.json", '{"dependencies":{"@ai-sdk/openai":"*"}}')
    report = scan_path(source).report
    assert report.ai_dependencies == ["@ai-sdk/openai"]
    assert report.files_scanned == 1 and report.score is None
