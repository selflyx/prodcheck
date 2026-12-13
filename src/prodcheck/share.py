"""Offline SVG badge and PNG report cards."""

from pathlib import Path

from .breakpoints import STAGE_NAMES, Pin, ranked_groups
from .html_report import score_band
from .models import Report
from .rules import CATEGORIES

BADGE_COLORS = {"red": "#aa3245", "orange": "#a14b16", "green": "#08735d", "grey": "#4b6266"}
CARD_COLORS = {"red": "#ff8792", "orange": "#ffad75", "green": "#78e4b9"}
PRIORITY_COLORS = {"high": CARD_COLORS["red"], "medium": CARD_COLORS["orange"], "low": "#98caf8"}
CARD_OUTPUTS = (("card.png", (1200, 630)), ("card-square.png", (1080, 1080)))
BADGE_NAME = "prodcheck-badge.svg"
BADGE_MARKDOWN = f"[![ProdCheck score]({BADGE_NAME})](https://github.com/selflyx/prodcheck)"

INK = "#eff8f6"
MUTED = "#b4c8c6"
MINT = "#9ae6d5"
BG = "#101a1d"
PANEL = "#172528"
BORDER = "#365055"


def write_badge(report: Report, path: Path) -> None:
    value = str(report.score) if report.score is not None else "ungraded"
    color = BADGE_COLORS[score_band(report.score) if report.score is not None else "grey"]
    right = 32 if report.score is not None else 67
    width = 76 + right
    if path.is_symlink():
        raise ValueError("Choose a badge path that is not a symbolic link.")
    path.write_text(
        f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="24" role="img" aria-label="prodcheck | {value}">
  <title>prodcheck | {value}</title>
  <clipPath id="r"><rect width="{width}" height="24" rx="5"/></clipPath>
  <g clip-path="url(#r)"><path fill="#22383c" d="M0 0h76v24H0z"/>
    <path fill="{color}" d="M76 0h{right}v24H76z"/></g>
  <g text-anchor="middle" fill="#fff" font-family="Verdana, sans-serif" font-size="11">
    <text x="38" y="16">prodcheck</text><text x="{76 + right / 2:g}" y="16">{value}</text>
  </g>
</svg>
""",
        encoding="utf-8",
    )


class ShareCard:
    def __init__(self, size: tuple[int, int]):
        from PIL import Image, ImageDraw

        self.width, self.height = size
        self.square = self.width == self.height
        self.image = Image.new("RGB", size, BG)
        self.draw = ImageDraw.Draw(self.image)
        self.fonts = {}

    def font(self, size: int, bold: bool = False):
        from PIL import ImageFont

        key = size, bold
        if key not in self.fonts:
            try:
                font = ImageFont.truetype("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf", size)
            except OSError:
                font = ImageFont.load_default(size=size)
            self.fonts[key] = font
        return self.fonts[key]

    def text(self, xy, value, size, *, color=INK, anchor="lt", bold=False):
        self.draw.text(xy, value, fill=color, font=self.font(size, bold), anchor=anchor)

    def panel(self, xy, radius=14, *, fill=PANEL):
        self.draw.rounded_rectangle(xy, radius, fill=fill, outline=BORDER, width=2)

    def gauge(self, x: int, y: int, value: int, label: str, radius: int, *, large=False):
        color = CARD_COLORS[score_band(value)]
        box = (x - radius, y - radius, x + radius, y + radius)
        self.draw.arc(box, 0, 360, fill=BORDER, width=8 if large else 5)
        if value:
            self.draw.arc(box, -90, -90 + 3.6 * value, fill=color, width=8 if large else 5)
        self.text((x, y), str(value), 50 if large else 29, color=color, anchor="mm", bold=True)
        self.text((x, y + radius + 11), label, 17 if large else 15, anchor="mt", bold=True)

    def scores(self, report: Report, left: int, top: int) -> int:
        if report.score is None:
            self.panel((left, top, self.width - left, top + 128))
            self.wrapped_text((left + 20, top + 26), report.coverage_message, self.width - 2 * left - 40)
            return top + 128
        height = 230 if self.square else 185
        self.panel((left, top, self.width - left, top + height))
        center = top + (96 if self.square else 76)
        self.gauge(
            left + 129, center, report.score, "Overall score", 68 if self.square else 60, large=True
        )
        self.text(
            (left + 129, center + (104 if self.square else 94)),
            f"Grade {report.grade}",
            16,
            color=MUTED,
            anchor="mt",
        )
        start = left + 245
        space = (self.width - left - start) / len(CATEGORIES)
        for index, category in enumerate(CATEGORIES):
            self.gauge(
                round(start + (index + 0.5) * space),
                center,
                report.categories[category],
                category,
                53 if self.square else 42,
            )
        return top + height

    def wrapped_text(self, xy, message: str, width: int):
        lines = []
        current = ""
        for word in message.split():
            candidate = f"{current} {word}".strip()
            if current and self.draw.textlength(candidate, font=self.font(20)) > width:
                lines.append(current)
                current = word
            else:
                current = candidate
        if current:
            lines.append(current)
        for index, line in enumerate(lines[:3]):
            if index == 2 and len(lines) > 3:
                line = line[: max(0, len(line) - 2)] + "…"
            self.text((xy[0], xy[1] + index * 27), line, 20)

    def priorities(self, pins: list[Pin], left: int, top: int) -> None:
        if not pins:
            return
        line_height = 86 if self.square else 52
        self.panel((left, top, self.width - left, top + 45 + line_height * len(pins)))
        self.text((left + 19, top + 13), "Fix these first", 22, bold=True)
        for index, pin in enumerate(pins):
            y = top + 48 + index * line_height
            color = PRIORITY_COLORS[pin.finding.severity]
            number = (left + 20, y, left + 47, y + 27)
            self.draw.ellipse(number, outline=color, width=2)
            self.text((left + 33, y + 13), str(pin.number), 13, color=color, anchor="mm", bold=True)
            self.text((left + 60, y + 2), pin.check.action, 21 if self.square else 18, bold=True)
            self.text(
                (left + 60, y + (31 if self.square else 24)),
                STAGE_NAMES[pin.check.stage],
                14,
                color=MUTED,
            )

    def render(self, report: Report) -> None:
        left = 52 if self.square else 54
        top = 56 if self.square else 44
        self.draw.rounded_rectangle((left, top, left + 42, top + 42), 10, fill="#214c47")
        self.text((left + 21, top + 20), "PC", 17, anchor="mm", bold=True, color=MINT)
        self.text((left + 54, top + 9), "ProdCheck", 25, bold=True)
        heading = top + (81 if self.square else 61)
        self.text((left, heading), "AI app readiness", 52 if self.square else 44, bold=True)
        gauges_top = heading + (87 if self.square else 61)
        scores_bottom = self.scores(report, left, gauges_top)
        pins = [sites[0] for sites in ranked_groups(report)[:3]]
        if report.score is not None:
            self.priorities(pins, left, scores_bottom + (24 if self.square else 12))
        self.text(
            (left, self.height - 32),
            f"{report.files_scanned} source files  ·  {len(report.findings)} findings",
            15,
            color=MUTED,
            anchor="lb",
        )


def write_cards(report: Report, directory: Path) -> None:
    for name, _ in CARD_OUTPUTS:
        if (directory / name).is_symlink():
            raise ValueError("Choose card output paths that are not symbolic links.")
    for name, size in CARD_OUTPUTS:
        card = ShareCard(size)
        card.render(report)
        card.image.save(directory / name, optimize=True)
