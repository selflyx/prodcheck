"""Public CLI and offline demo."""

import json
import sys
from enum import Enum
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

import typer

from . import __version__
from .explain import ProviderError, explain
from .fixes import FIXABLE, init_evals, make_edits
from .render import render_html, render_text, report_data, sarif
from .scanner import scan_path
from .share import BADGE_MARKDOWN, BADGE_NAME, CARD_OUTPUTS, write_badge, write_cards

app = typer.Typer(
    add_completion=False,
    no_args_is_help=False,
    invoke_without_command=True,
    pretty_exceptions_enable=False,
    help="Check whether an AI app is ready for production. Use prodcheck [PATH] [OPTIONS].",
)


class Format(str, Enum):
    text = "text"
    html = "html"
    json = "json"
    sarif = "sarif"


class Provider(str, Enum):
    claude = "claude"
    codex = "codex"
    mock = "mock"


def fail(message: str, code: int = 2) -> None:
    typer.secho(message, fg="red", err=True)
    raise typer.Exit(code)


def write_output(path: Path, content: str) -> None:
    if path.is_symlink():
        raise ValueError("Choose an output path that is not a symbolic link.")
    path.write_text(content, encoding="utf-8")


@app.callback()
def root(version: bool = typer.Option(False, "--version", is_eager=True)) -> None:
    """Scan source code and review the production report card."""
    if version:
        typer.echo(__version__)
        raise typer.Exit()


@app.command()
def scan(
    path: Path = typer.Argument(Path("."), help="Directory or source file to scan."),
    format_: Format = typer.Option(Format.text, "--format", help="Report format."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Save HTML, JSON, or SARIF here."),
    fail_under: int | None = typer.Option(
        None, "--fail-under", min=0, max=100, help="Exit 1 if the score is below this value."
    ),
    quiet: bool = typer.Option(False, "--quiet", help="Suppress scan progress on stderr."),
    include_tests: bool = typer.Option(False, "--include-tests", help="Include tests and fixtures."),
    include_examples: bool = typer.Option(
        False, "--include-examples", help="Include examples and docs."
    ),
    badge: bool = typer.Option(False, "--badge", help="Write prodcheck-badge.svg for your README."),
    card: bool = typer.Option(False, "--card", help="Write landscape and square PNG share cards."),
    explain_: bool = typer.Option(False, "--explain", help="Add a prioritized explanation."),
    provider: Provider = typer.Option(Provider.mock, "--provider", help="Explanation provider."),
) -> None:
    """Scan Python and TS/JS. This is the default command."""
    if output and format_ is Format.text:
        fail("--output supports html, json, and sarif.")
    artifacts = ([BADGE_NAME] if badge else []) + ([name for name, _ in CARD_OUTPUTS] if card else [])
    if output and output.resolve() in {Path(name).resolve() for name in artifacts}:
        fail("Choose a different report output path from the badge and cards.")
    try:
        last_update = 0.0

        def progress(done: int, total: int) -> None:
            nonlocal last_update
            now = monotonic()
            if done == 0 or done == total or now - last_update >= 1:
                typer.echo(f"ProdCheck scan: {done}/{total} source files processed", err=True)
                last_update = now

        report = scan_path(
            path,
            collect_previews=format_ is Format.html,
            include_tests=include_tests,
            include_examples=include_examples,
            progress=None if quiet else progress,
        ).report
        plan = explain(report, provider.value) if explain_ else ""
        match format_:
            case Format.text:
                render_text(report)
                if plan:
                    typer.echo(f"\nPrioritized plan\n{plan}")
            case Format.html:
                document = render_html(report)
                destination = output or Path("prodcheck-report.html")
                write_output(destination, document)
                typer.echo("Wrote HTML report.")
                if plan:
                    typer.echo(f"\nPrioritized plan\n{plan}")
            case Format.json:
                data = report_data(report)
                if plan:
                    data["explanation"] = plan
                document = json.dumps(data, indent=2, ensure_ascii=True)
                if output:
                    write_output(output, document + "\n")
                else:
                    typer.echo(document)
            case Format.sarif:
                payload = sarif(report)
                if plan:
                    payload["runs"][0]["properties"]["explanation"] = plan
                document = json.dumps(payload, indent=2, ensure_ascii=True)
                if output:
                    write_output(output, document + "\n")
                else:
                    typer.echo(document)
        machine_stdout = not output and format_ in {Format.json, Format.sarif}
        if badge:
            write_badge(report, Path(BADGE_NAME))
            typer.echo(BADGE_MARKDOWN, err=machine_stdout)
        if card:
            write_cards(report, Path("."))
            typer.echo("Wrote card.png and card-square.png.", err=machine_stdout)
    except (ValueError, ProviderError) as exc:
        fail(str(exc))
    except OSError:
        fail("Could not read the scan target or write the report.")
    if not report.files_scanned:
        raise typer.Exit(2)
    if fail_under is not None and report.score is not None and report.score < fail_under:
        raise typer.Exit(1)


@app.command()
def fix(
    path: Path = typer.Argument(Path("."), help="Directory or source file to patch."),
    rule: str = typer.Option(..., "--rule", help="PC001, PC002, or PC003."),
    write: bool = typer.Option(False, "--write", help="Apply safe edits to source."),
    include_tests: bool = typer.Option(False, "--include-tests", help="Include tests and fixtures."),
    include_examples: bool = typer.Option(
        False, "--include-examples", help="Include examples and docs."
    ),
) -> None:
    """Show a unified diff for supported fixes. Add --write to apply it."""
    rule = rule.upper()
    if rule not in FIXABLE:
        fail("Choose PC001, PC002, or PC003.")
    try:
        result = scan_path(
            path, collect_patches=True, collect_previews=False,
            include_tests=include_tests, include_examples=include_examples
        )
        if not result.report.files_scanned:
            fail("No supported source files were analyzed.")
        edits = make_edits(result.sources, rule)
        for edit in edits:
            typer.get_binary_stream("stdout").write(edit.diff().encode("utf-8"))
            if write:
                edit.write()
        if not edits:
            typer.echo("No safe edits for this rule.")
        elif write:
            typer.echo(f"Updated {len(edits)} file(s).", err=True)
    except (ValueError, SyntaxError) as exc:
        fail("Could not generate safe edits." if isinstance(exc, SyntaxError) else str(exc))
    except OSError:
        fail("Could not read or update the source file.")


def copy_sample(root: Path) -> None:
    for source in files("prodcheck").joinpath("sample").iterdir():
        if source.name.endswith(".txt"):
            (root / source.name.removesuffix(".txt")).write_bytes(source.read_bytes())


@app.command()
def demo(
    output: Path = typer.Option(Path("prodcheck-report.html"), "--output", "-o"),
    sample_dir: Path | None = typer.Option(
        None, "--sample-dir", help="Save demo source in a new directory."
    ),
) -> None:
    """Run the scanner on the bundled AI app entirely offline."""
    try:
        with TemporaryDirectory(prefix="prodcheck-demo-") as work:
            target = sample_dir or Path(work)
            if sample_dir is not None:
                target.mkdir()
            copy_sample(target)
            report = scan_path(target, include_tests=True, include_examples=True).report
            report.project_name = "Cedar Desk"
            render_text(report)
            write_output(output, render_html(report))
            typer.echo(f"\nDeterministic plan\n{explain(report, 'mock')}")
            typer.echo("\nWrote HTML report. Open it in a browser to review the report card.")
    except FileExistsError:
        fail("Choose a new sample directory.")
    except (OSError, ValueError):
        fail("Could not prepare the demo or write the report.")


@app.command("init-evals")
def evals(path: Path = typer.Argument(Path("."), help="Existing project directory.")) -> None:
    """Create a Promptfoo starter that runs with the echo provider."""
    try:
        init_evals(path.resolve())
    except FileExistsError:
        fail("promptfooconfig.yaml already exists.")
    except OSError:
        fail("Could not write the starter config.")
    typer.echo("Created promptfooconfig.yaml. Replace the example with cases for your app.")


@app.command()
def mcp(
    root_: Path = typer.Option(Path("."), "--root", help="Restrict scans to this directory tree."),
) -> None:
    """Start the read-only MCP server over stdio."""
    from .mcp_server import create_server

    try:
        create_server(root_).run(transport="stdio")
    except (ValueError, OSError):
        fail("Could not start MCP. Check the workspace root.")


def main() -> None:
    args = sys.argv[1:]
    commands = {"scan", "fix", "demo", "init-evals", "mcp", "--help", "--version", "-h"}
    if not args or args[0] not in commands:
        args = ["scan", *args]
    if args[0] == "-h":
        args[0] = "--help"
    app(args=args, prog_name="prodcheck")


if __name__ == "__main__":
    main()
