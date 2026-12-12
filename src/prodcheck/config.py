"""Project configuration and inline suppression syntax."""

import re
import tomllib
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .rules import RULES

IGNORE = re.compile(r"\bprodcheck:\s*ignore\s+(PC\d{3}(?:[\s,]+PC\d{3})*)\b")
DEFAULT_MAX_FILE_BYTES = 512 * 1024
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    ".next",
    ".tox",
    ".ruff_cache",
    ".pytest_cache",
    "__pycache__",
    "dist",
    "build",
    "coverage",
    "vendor",
}


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")
    disable: list[str] = []
    ignore: list[str] = []
    max_file_bytes: int = Field(default=DEFAULT_MAX_FILE_BYTES, ge=1, le=DEFAULT_MAX_FILE_BYTES)

    @field_validator("disable")
    @classmethod
    def known_rules(cls, value: list[str]) -> list[str]:
        if set(value) - RULES.keys():
            raise ValueError("unknown rule ID in disable")
        return value

    def ignores(self, name: str) -> bool:
        return any(
            fnmatchcase(name, pattern.rstrip("/"))
            or name.startswith(pattern.rstrip("/") + "/")
            or PurePosixPath(name).match(pattern.rstrip("/"))
            or (pattern.startswith("**/") and fnmatchcase(name, pattern[3:]))
            for pattern in self.ignore
            if pattern.rstrip("/")
        )


def load_config(root: Path) -> Config:
    path = root / "prodcheck.toml"
    if not path.is_file() or path.is_symlink():
        return Config()
    try:
        with path.open("rb") as handle:
            if path.stat().st_size > 131072:
                raise ValueError("too large")
            return Config.model_validate(tomllib.load(handle))
    except (OSError, ValueError, ValidationError) as exc:
        raise ValueError(
            "Invalid prodcheck.toml. Use disable and ignore lists and a valid max_file_bytes."
        ) from exc


def suppression_map(comments: list[tuple[int, str]]) -> dict[int, set[str]]:
    found: dict[int, set[str]] = {}
    for line, comment in comments:
        match = IGNORE.search(comment)
        if match:
            found.setdefault(line, set()).update(re.findall(r"PC\d{3}", match[1]))
    return found
