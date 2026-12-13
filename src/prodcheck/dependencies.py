"""Read declared model packages without resolving or installing dependencies."""

import json
import re
import tomllib
from collections.abc import Iterator
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .sdk_patterns import JS_PACKAGES, PY_PACKAGES

JS_SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies")
JS_NAMES = JS_PACKAGES.keys() | {
    "@anthropic-ai/claude-agent-sdk",
    "@google-cloud/vertexai",
    "@huggingface/inference",
    "@openai/agents",
    "@openai/agents-core",
    "@openrouter/sdk",
    "llamaindex",
}
JS_PREFIXES = ("@ai-sdk/", "@langchain/", "@llamaindex/", "@mastra/")
NPM_PACKAGE = r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+"
NPM_NAME = re.compile(NPM_PACKAGE)
NPM_ALIAS = re.compile(rf"npm:({NPM_PACKAGE})(?:@.*)?")
SCOPED_WRAPPER = re.compile(r"@[a-z0-9_.-]+/(?:ai|llm|agents|ai-agents|llm-agents)")
PY_NAMES = {name for name in PY_PACKAGES if "." not in name} | {
    "crewai",
    "dspy",
    "google-cloud-aiplatform",
    "google-genai",
    "google-generativeai",
    "haystack-ai",
    "instructor",
    "langchain",
    "langgraph",
    "llama-index",
    "llamaindex",
    "openai-agents",
    "pydantic-ai",
    "semantic-kernel",
    "smolagents",
    "transformers",
}
PY_PREFIXES = ("langchain-", "langgraph-", "llama-index-", "pydantic-ai-")
PIP_LINE = re.compile(r"\s+(?:#|--hash(?:=|\s))")


def is_manifest(path: Path) -> bool:
    name = path.name.lower()
    return name in {"package.json", "pyproject.toml"} or (
        name.startswith("requirements") and name.endswith(".txt")
    )


def table(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def javascript_dependencies(manifest: dict) -> Iterator[str]:
    for section in JS_SECTIONS:
        for name, spec in table(manifest.get(section)).items():
            names = [name]
            if isinstance(spec, str) and (alias := NPM_ALIAS.fullmatch(spec)):
                names.append(alias[1])
            for package in names:
                if NPM_NAME.fullmatch(package) and (
                    package in JS_NAMES
                    or package.startswith(JS_PREFIXES)
                    or SCOPED_WRAPPER.fullmatch(package)
                ):
                    yield package


def python_dependency(declaration: object) -> str | None:
    if not isinstance(declaration, str):
        return None
    try:
        name = canonicalize_name(Requirement(declaration).name)
    except InvalidRequirement:
        return None
    return name if name in PY_NAMES or name.startswith(PY_PREFIXES) else None


def python_declarations(manifest: dict) -> Iterator[object]:
    project = table(manifest.get("project"))
    groups = [project.get("dependencies")]
    groups.extend(table(project.get("optional-dependencies")).values())
    groups.extend(table(manifest.get("dependency-groups")).values())
    for group in groups:
        if isinstance(group, list):
            yield from group
    poetry = table(table(manifest.get("tool")).get("poetry"))
    yield from table(poetry.get("dependencies"))
    yield from table(poetry.get("dev-dependencies"))
    for group in table(poetry.get("group")).values():
        yield from table(table(group).get("dependencies"))


def read_manifest(path: Path, max_bytes: int) -> set[str] | None:
    """Return None when the file exceeds the configured byte limit."""
    with path.open("rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        return None
    source = raw.decode("utf-8-sig")
    name = path.name.lower()
    if name == "package.json":
        return set(javascript_dependencies(table(json.loads(source))))
    if name == "pyproject.toml":
        declarations = python_declarations(tomllib.loads(source))
    else:
        lines = re.sub(r"\\\r?\n", " ", source).splitlines()
        declarations = (PIP_LINE.split(line, maxsplit=1)[0].strip() for line in lines)
    return {package for declaration in declarations if (package := python_dependency(declaration))}
