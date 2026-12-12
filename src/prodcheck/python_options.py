"""Resolve visible Python option bags without guessing what opaque kwargs contain."""

import ast
from collections.abc import Callable
from dataclasses import dataclass, field

CONFIG_KEYS = {"config", "generation_config", "model_kwargs", "http_options", "options"}


@dataclass
class Options:
    fields: dict[str, ast.AST] = field(default_factory=dict)
    opaque: bool = False

    def merge(self, other: "Options") -> None:
        self.fields.update(other.fields)
        self.opaque |= other.opaque


def key(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def mapping(node: ast.AST, lookup: Callable[[ast.AST], Options | None], depth: int = 0) -> Options:
    if depth >= 6:
        return Options(opaque=True)
    if not isinstance(node, ast.Dict):
        return lookup(node) or Options(opaque=True)
    result = Options()
    for key_node, value in zip(node.keys, node.values):
        if key_node is None:
            result.merge(mapping(value, lookup, depth + 1))
        elif (label := key(key_node)) is not None:
            result.fields[label] = value
        else:
            result.opaque = True
    return result


def options_for(
    call: ast.Call | None,
    lookup: Callable[[ast.AST], Options | None],
    bound: Callable[[str], ast.AST | None],
    depth: int = 0,
) -> Options:
    if call is None:
        return Options()
    if depth >= 6:
        return Options(opaque=True)
    result = Options()
    for kw in call.keywords:
        if kw.arg is None:
            result.merge(mapping(kw.value, lookup, depth + 1))
        else:
            result.fields[kw.arg] = kw.value
    for option in CONFIG_KEYS & result.fields.keys():
        value = result.fields[option]
        candidate = (bound(value.id) or value) if isinstance(value, ast.Name) else value
        if isinstance(candidate, ast.Call):
            result.merge(options_for(candidate, lookup, bound, depth + 1))
        elif isinstance(candidate, ast.Dict) or isinstance(value, ast.Name) and lookup(value):
            result.merge(mapping(value, lookup, depth + 1))
    return result
