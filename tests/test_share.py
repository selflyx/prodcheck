import json
from pathlib import Path
from xml.etree import ElementTree

import pytest
from PIL import Image
from typer.testing import CliRunner

from prodcheck.cli import app
from prodcheck.models import make_finding, score_report
from prodcheck.share import BADGE_MARKDOWN, ShareCard, write_badge, write_cards


@pytest.mark.parametrize(
    ("score", "color"),
    [
        (0, "#aa3245"),
        (49, "#aa3245"),
        (50, "#a14b16"),
        (89, "#a14b16"),
        (90, "#08735d"),
        (100, "#08735d"),
        (None, "#4b6266"),
    ],
)
def test_badge_uses_the_score_band_and_handles_ungraded(tmp_path, score, color):
    report = score_report([], 1, [], model_calls=int(score is not None)).model_copy(
        update={"score": score}
    )
    target = tmp_path / "badge.svg"
    write_badge(report, target)
    svg = ElementTree.parse(target).getroot()
    assert svg.attrib["aria-label"] == f"prodcheck | {score if score is not None else 'ungraded'}"
    assert color in target.read_text()


@pytest.mark.parametrize("graded", [True, False])
def test_card_exports_both_png_sizes(tmp_path, graded):
    report = score_report([], 1, [], model_calls=int(graded))
    write_cards(report, tmp_path)
    for name, size in (("card.png", (1200, 630)), ("card-square.png", (1080, 1080))):
        with Image.open(tmp_path / name) as card:
            assert card.size == size and card.format == "PNG"
            palette = {color for _, color in card.getcolors(1_000_000)}
            assert len(palette) > 20
            assert ((120, 228, 185) in palette) is graded


def test_cli_asset_flags_generate_report_without_polluting_json(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("app.py").write_text("from openai import OpenAI\nOpenAI().responses.create(input='Hi')\n")
    runner = CliRunner()
    result = runner.invoke(app, ["scan", "--format", "json", "--badge", "--card", "--quiet"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["model_calls"] == 1
    assert BADGE_MARKDOWN in result.stderr
    assert all(Path(path).is_file() for path in ("prodcheck-badge.svg", "card.png", "card-square.png"))


def test_cli_rejects_overlapping_report_and_asset_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["scan", "--format", "html", "--output", "card.png", "--card"])
    assert result.exit_code == 2
    assert not Path("card.png").exists()


def test_each_card_renders_the_same_three_distinct_fixes(tmp_path, monkeypatch):
    findings = [
        make_finding(rule, "app.py", line, "python")
        for line, rule in enumerate(("PC006", "PC006", "PC004", "PC001", "PC003"), 1)
    ]
    report = score_report(findings, 1, [], model_calls=3)
    calls = []
    real = ShareCard.priorities

    def capture(card, pins, left, top):
        calls.append(((card.width, card.height), [pin.finding.rule_id for pin in pins]))
        return real(card, pins, left, top)

    monkeypatch.setattr(ShareCard, "priorities", capture)
    write_cards(report, tmp_path)
    expected = ["PC006", "PC004", "PC001"]
    assert calls == [((1200, 630), expected), ((1080, 1080), expected)]
