"""Small, redacted source previews captured during the scan."""

from bisect import bisect_right
from difflib import SequenceMatcher
from itertools import accumulate

from .models import FindingPreview, safe_text
from .source_text import source_lines


def snippet(line: str) -> str:
    cleaned = safe_text(line.rstrip("\r\n").expandtabs(4))
    return cleaned if len(cleaned) <= 500 else cleaned[:499] + "…"


class SourcePreview:
    def __init__(self, source: str):
        self.lines = source_lines(source)
        self.starts = [0, *accumulate(map(len, self.lines))]

    def for_finding(self, line: int, patches: list[tuple[int, str]]) -> FindingPreview:
        original = snippet(self.lines[line - 1]) if line <= len(self.lines) else ""
        if not patches:
            return FindingPreview(source_line=original)
        offsets = sorted(set(patches), reverse=True)
        start = min(bisect_right(self.starts[:-1], offset) - 1 for offset, _ in offsets)
        end = max(bisect_right(self.starts[:-1], offset) - 1 for offset, _ in offsets) + 1
        before = self.lines[start:end]
        updated = "".join(before)
        for offset, addition in offsets:
            relative = offset - self.starts[start]
            updated = updated[:relative] + addition + updated[relative:]
        after = source_lines(updated)
        changed_lines = sum(
            end - start
            for tag, _, _, start, end in SequenceMatcher(None, before, after).get_opcodes()
            if tag != "equal"
        )
        return FindingPreview(
            source_line=original,
            before=[snippet(raw) for raw in before],
            after=[snippet(raw) for raw in after],
            patch_lines=changed_lines,
        )
