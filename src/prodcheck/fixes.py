"""Preview narrow, provider-specific edits and write them only on request."""

import ast
import difflib
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml

from .models import SECRET
from .scanner import Source
from .source_text import newline_at, source_lines

FIXABLE = {"PC001", "PC002", "PC003"}


@dataclass
class Edit:
    source: Source
    updated: str

    def diff(self) -> str:
        before = source_lines(self.source.text)
        after = source_lines(self.updated)
        ending = newline_at(self.source.text, 0)
        lines = difflib.unified_diff(
            before, after, f"a/{self.source.display}", f"b/{self.source.display}", lineterm=ending
        )
        return "".join(
            SECRET.sub("[REDACTED]", line)
            if line.endswith(("\n", "\r"))
            else SECRET.sub("[REDACTED]", line) + ending + "\\ No newline at end of file" + ending
            for line in lines
        )

    def write(self) -> None:
        path = self.source.path
        if path.is_symlink() or path.resolve() != path or path.read_bytes() != self.source.raw:
            raise ValueError("Source changed after preview. Run the fix again.")
        encoding = "utf-8-sig" if self.source.raw.startswith(b"\xef\xbb\xbf") else "utf-8"
        mode = stat.S_IMODE(path.stat().st_mode)
        tmp: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
                tmp = Path(handle.name)
                handle.write(self.updated.encode(encoding))
            tmp.chmod(mode)
            if path.is_symlink() or path.read_bytes() != self.source.raw:
                raise ValueError("Source changed before replacement. Run the fix again.")
            os.replace(tmp, path)
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)


def make_edits(sources: list[Source], rule_id: str) -> list[Edit]:
    edits = []
    for source in sources:
        patches = {
            patch
            for (rule, _), patches in source.analysis.patches.items()
            if rule == rule_id
            for patch in patches
        }
        updated = source.text
        for offset, text in sorted(patches, reverse=True):
            updated = updated[:offset] + text + updated[offset:]
        if updated == source.text:
            continue
        if source.language == "python":
            ast.parse(updated)
        edits.append(Edit(source, updated))
    return edits


def init_evals(root: Path) -> Path:
    path = root / "promptfooconfig.yaml"
    # Adapted from promptfoo/promptfoo (MIT), examples/simple-cli/promptfooconfig.yaml
    config = {
        "description": "ProdCheck starter: validate a recorded response against an expected value",
        "prompts": ["{{recorded_response}}"],
        "providers": ["echo"],
        "tests": [
            {
                "vars": {"recorded_response": "Your order is ready for pickup."},
                "assert": [{"type": "equals", "value": "Your order is ready for pickup."}],
            }
        ],
    }
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write("# Replace the recorded response and assertion with representative app cases.\n")
        yaml.safe_dump(config, handle, sort_keys=False)
    return path
