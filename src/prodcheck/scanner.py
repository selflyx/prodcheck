"""Scan source text without importing the application or following links."""

import ast
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .analysis import Analysis
from .config import DEFAULT_MAX_FILE_BYTES, SKIP_DIRS, Config, load_config, suppression_map
from .dependencies import is_manifest, read_manifest
from .js_scan import analyze_javascript
from .models import Report, make_finding, safe_text, score_report
from .python_cli import Arguments, CommandSummaries, Fuel, Resolve, Value
from .python_scan import analyze_python
from .rules import WEIGHTS

JS_EXT = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
SOURCE_EXT = {".py", *JS_EXT}
MAX_BYTES = DEFAULT_MAX_FILE_BYTES
EVAL_CONFIGS = {"promptfooconfig.yaml", "promptfooconfig.yml", "promptfooconfig.json", "deepeval.toml"}
EVAL_PARTS = {"eval", "evals", "evaluations", "llm_tests", "model_tests"}
EVAL_WORDS = {"eval", "llm", "model", "prompt", "rag", "agent"}
TEST_DIRS = {"test", "tests", "__tests__", "fixtures", "__fixtures__"}
EXAMPLE_DIRS = {"example", "examples", "doc", "docs"}
COPY_DIRS = {"i18n", "locale", "locales", "translations", "l10n", "messages"}


@dataclass(frozen=True)
class ScanScope:
    root: Path
    include_tests: bool = False
    include_examples: bool = False
    parent_dirs: frozenset[str] = frozenset()

    @classmethod
    def at_root(cls, root: Path, include_tests: bool, include_examples: bool) -> "ScanScope":
        project = next((parent for parent in root.parents if (parent / ".git").exists()), root.parent)
        parts = frozenset(part.lower() for part in root.relative_to(project).parts)
        return cls(root, include_tests, include_examples, parts)

    def directories(self, path: Path) -> frozenset[str]:
        return self.parent_dirs | {part.lower() for part in path.parent.relative_to(self.root).parts}

    def accepts(self, path: Path) -> bool:
        dirs = self.directories(path)
        stem = path.stem.lower()
        is_test = (
            dirs & TEST_DIRS or stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec"))
        )
        return (self.include_tests or not is_test) and (self.include_examples or not dirs & EXAMPLE_DIRS)


@dataclass
class Source:
    path: Path
    text: str
    raw: bytes
    language: str
    analysis: Analysis
    display: str


@dataclass
class Scan:
    root: Path
    report: Report
    sources: list[Source] = field(default_factory=list)


def repository_files(path: Path, config, warnings: list[str]):
    if path.is_file():
        if not config.ignores(path.name):
            yield path
        return

    def on_error(_: OSError) -> None:
        warnings.append("A directory could not be read.")

    for directory, dirs, files in os.walk(path, onerror=on_error, followlinks=False):
        parent = Path(directory)
        dirs[:] = sorted(
            name
            for name in dirs
            if name not in SKIP_DIRS
            and not (parent / name).is_symlink()
            and not config.ignores((parent / name).relative_to(path).as_posix())
        )
        for name in sorted(files):
            file = parent / name
            if not file.is_symlink() and not config.ignores(file.relative_to(path).as_posix()):
                yield file


def eval_present(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    stem = path.stem.lower().replace("-", "_").replace(".", "_")
    words = set(stem.split("_"))
    return path.name.lower() in EVAL_CONFIGS or (
        path.suffix.lower() in SOURCE_EXT | {".yaml", ".yml", ".json", ".jsonl", ".csv"}
        and (
            bool(set(rel.parts[:-1]) & EVAL_PARTS)
            or ("test" in words or "spec" in words)
            and bool(words & EVAL_WORDS)
            or "eval" in words
            or "evals" in words
        )
    )


def declared_ai_packages(
    paths: list[Path], root: Path, max_bytes: int, warnings: list[str]
) -> list[str]:
    packages = set()
    for path in paths:
        label = safe_text(path.relative_to(root).as_posix())
        try:
            discovered = read_manifest(path, max_bytes)
        except (OSError, ValueError, RecursionError):
            warnings.append(f"{label}: Dependency manifest could not be read or parsed.")
            continue
        if discovered is None:
            warnings.append(f"{label}: Dependency manifest exceeds the {max_bytes}-byte limit.")
        else:
            packages.update(discovered)
    return sorted(packages)


def package_prefix(root: Path) -> tuple[str, ...]:
    names = []
    while root.name.isidentifier() and (root / "__init__.py").is_file():
        names.append(root.name)
        root = root.parent
    return tuple(reversed(names))


def python_package(root: Path, path: Path, prefix: tuple[str, ...]) -> str:
    parts = path.relative_to(root).parts[:-1]
    if not prefix and parts[:1] == ("src",):
        parts = parts[1:]
    return ".".join((*prefix, *parts))


def imported_builders(root: Path, prefix: tuple[str, ...], config: Config, scope: ScanScope) -> Resolve:
    """Read reachable project helpers lazily, subject to the same file bounds as the scan."""
    summaries: dict[str, CommandSummaries | None] = {}

    def load(module: str) -> CommandSummaries | None:
        parts = tuple(module.split("."))
        if not all(part.isidentifier() for part in parts):
            return None
        inside = parts[len(prefix) :] if parts[: len(prefix)] == prefix else parts
        roots = (root,) if prefix else (root, root / "src")
        for base in roots:
            if inside:
                stem = base.joinpath(*inside)
                paths = (stem.with_suffix(".py"), stem / "__init__.py")
            else:
                paths = (base / "__init__.py",)
            for path in paths:
                relative = path.relative_to(root)
                if (
                    config.ignores(relative.as_posix())
                    or SKIP_DIRS.intersection(relative.parts)
                    or not scope.accepts(path)
                ):
                    continue
                try:
                    if (
                        path.resolve() != path
                        or not path.is_file()
                        or path.stat().st_size > config.max_file_bytes
                    ):
                        continue
                    with path.open("rb") as handle:
                        raw = handle.read(config.max_file_bytes + 1)
                    if len(raw) <= config.max_file_bytes:
                        module_package = python_package(root, path, prefix)
                        return CommandSummaries(ast.parse(raw.decode("utf-8-sig")), module_package)
                except (OSError, UnicodeError, SyntaxError, ValueError, RecursionError):
                    continue
        return None

    def resolve(key: str, args: Arguments, depth: int, fuel: Fuel) -> Value:
        module, dot, member = key.rpartition(".")
        if not dot:
            return None
        if module not in summaries:
            summaries[module] = load(module)
        summary = summaries[module]
        return summary.resolve(member, args, depth, fuel, resolve) if summary else None

    return resolve


def scan_path(
    path: Path | str,
    *,
    collect_patches: bool = False,
    include_tests: bool = False,
    include_examples: bool = False,
    progress: Callable[[int, int], None] | None = None,
) -> Scan:
    supplied = Path(path).expanduser()
    if supplied.is_symlink():
        raise ValueError("Choose a real file or directory.")
    target = supplied.resolve()
    if not (target.is_file() or target.is_dir()):
        raise ValueError("Scan path must be a readable file or directory.")
    if target.is_file() and target.suffix.lower() not in SOURCE_EXT:
        raise ValueError("Select a Python, TypeScript, JavaScript file or a directory.")
    root = target if target.is_dir() else target.parent
    config = load_config(root)
    findings, warnings, sources = [], [], []
    first_model = None
    has_eval = False
    scanned = model_calls = 0
    candidates = []
    manifests = []
    scope = ScanScope.at_root(root, include_tests, include_examples)
    for file in repository_files(target, config, warnings):
        if not file.is_file():
            continue
        has_eval |= eval_present(file, root)
        if is_manifest(file):
            manifests.append(file)
        if file.suffix.lower() in SOURCE_EXT and scope.accepts(file):
            candidates.append(file)
    prefix = package_prefix(root)
    imported_builder = imported_builders(root, prefix, config, scope)
    total = len(candidates)
    if progress:
        progress(0, total)
    oversized = f"skipped source larger than {config.max_file_bytes} bytes (limit {config.max_file_bytes / 1024:g} KiB)."
    for index, file in enumerate(candidates, 1):
        ext = file.suffix.lower()
        label = safe_text(file.relative_to(root).as_posix())
        try:
            if file.stat().st_size > config.max_file_bytes:
                warnings.append(f"{label}: {oversized}")
                continue
            with file.open("rb") as handle:
                raw = handle.read(config.max_file_bytes + 1)
            if len(raw) > config.max_file_bytes:
                warnings.append(f"{label}: {oversized}")
                continue
            source = raw.decode("utf-8-sig")
            language = "python" if ext == ".py" else "javascript"
            check_secrets = not (
                scope.directories(file) & ({"docs", "doc"} | COPY_DIRS)
                or file.name.lower().startswith(("readme.", ".env.example"))
            )
            analysis = (
                analyze_python(
                    source,
                    imported_builder,
                    package=python_package(root, file, prefix),
                    check_secrets=check_secrets,
                )
                if language == "python"
                else analyze_javascript(source, check_secrets=check_secrets)
            )
        except (SyntaxError, UnicodeError, OSError, RecursionError, ValueError) as exc:
            reason = {
                "SyntaxError": "Python syntax could not be parsed.",
                "UnicodeDecodeError": "Source is not UTF-8.",
            }.get(type(exc).__name__, "Source could not be analyzed.")
            warnings.append(f"{label}: {reason}")
            continue
        finally:
            if progress:
                progress(index, total)
        warnings.extend(f"{label}: {limit}." for limit in sorted(analysis.limits))
        scanned += 1
        model_calls += len(analysis.model_lines)
        if first_model is None and analysis.model_lines:
            first_model = label, min(analysis.model_lines), language
        ignored = suppression_map(analysis.comments)
        for rule_id, line in sorted(analysis.hits):
            if rule_id in config.disable or rule_id in ignored.get(line, set()):
                analysis.patches.pop((rule_id, line), None)
            else:
                findings.append(
                    make_finding(
                        rule_id, label, line, language, transport=analysis.transports.get(line, "sdk")
                    )
                )
        if collect_patches and analysis.patches:
            sources.append(Source(file, source, raw, language, analysis, label))
    if first_model and target.is_dir() and not has_eval and "PC011" not in config.disable:
        findings.append(make_finding("PC011", *first_model))
    if not scanned:
        warnings.append("No supported source files were analyzed.")
    ai_dependencies = []
    if not model_calls:
        if target.is_file():
            try:
                manifests = [
                    entry
                    for entry in sorted(root.iterdir())
                    if is_manifest(entry)
                    and not config.ignores(entry.name)
                    and not entry.is_symlink()
                    and entry.is_file()
                ]
            except OSError:
                warnings.append("Dependency manifests could not be listed.")
        ai_dependencies = declared_ai_packages(manifests, root, config.max_file_bytes, warnings)
    findings.sort(key=lambda item: (-WEIGHTS[item.severity], item.path, item.line, item.rule_id))
    report = score_report(
        findings, scanned, warnings, model_calls=model_calls, ai_dependencies=ai_dependencies
    )
    return Scan(root, report, sources)
