"""Physical source lines and local newline selection for edits."""

import re

NEWLINE = re.compile(r"\r\n|\r|\n")


def source_lines(text: str) -> list[str]:
    lines = []
    start = 0
    for match in NEWLINE.finditer(text):
        lines.append(text[start : match.end()])
        start = match.end()
    if start < len(text):
        lines.append(text[start:])
    return lines


def newline_at(text: str, offset: int) -> str:
    """Use the terminator on the edited line, or the nearest preceding one at EOF."""
    following = NEWLINE.search(text, offset)
    if following:
        return following[0]
    left = max(text.rfind("\n", 0, offset), text.rfind("\r", 0, offset))
    if left < 0:
        return "\n"
    return "\r\n" if left and text[left - 1 : left + 1] == "\r\n" else text[left]
