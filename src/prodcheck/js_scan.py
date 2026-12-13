"""TypeScript and JavaScript lexical heuristics with balanced call and block boundaries."""

import bisect
import re
from collections.abc import Callable
from dataclasses import dataclass, replace

from .analysis import (
    BUDGET,
    FALLBACK,
    LOG,
    LOOP_BUDGET,
    MODEL,
    MOVING,
    RETRIEVAL,
    RETRY,
    TIMEOUT,
    TOKENS,
    USER_NAME,
    Analysis,
)
from .cli_patterns import NODE_LAUNCHERS, command_words, provider_for_argv
from .models import has_secret
from .sdk_patterns import METHODS, js_family, valid_client
from .secret_context import TRANSLATION_CALLS, is_hint_field
from .source_text import NEWLINE, newline_at

LEX = re.compile(
    r"(?P<comment>//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z))"
    r"|(?P<string>\"(?:\\[\s\S]|[^\"\\])*\"|'(?:\\[\s\S]|[^'\\])*'|"
    r"`(?:\\[\s\S]|[^`\\])*`)"
    r"|(?P<word>[A-Za-z_$][\w$]*|\d+(?:\.\d+)?)"
    r"|(?P<symbol>=>|\.\.\.|\?\.|[^\s])"
)
IDENTIFIER = re.compile(r"^[A-Za-z_$][\w$]*$")
SINK = re.compile(
    r"(?:^|\.)(?:eval|Function|exec|execSync|execFile|spawn|spawnSync|"
    r"execute|executemany|executescript|query|\$queryRawUnsafe|\$executeRawUnsafe)$"
)
VALIDATE = re.compile(r"(?:^|\.)(?:parse|safeParse|validate|validateArgs|validateToolArgs|assertArgs)$")
TOOL_CALLS = {"dispatchTool", "callTool", "executeTool", "runTool", "invokeTool"}
HTTP = re.compile(
    r"(?:\b(?:export|async)\b[^{}]*\b(?:GET|POST|PUT|PATCH|DELETE)\s*(?:\(|=)"
    r"|\b(?:app|router|server)\s*\.\s*(?:get|post|put|patch|delete|route)\s*\()",
    re.S,
)


RETRIEVAL_METHODS = {"retrieve", "similaritySearch", "vectorSearch", "getRelevantDocuments"}
ASSISTANT_RUNS = {
    "beta.threads.runs.create",
    "beta.threads.runs.createAndPoll",
    "beta.threads.runs.stream",
    "beta.threads.runs.submitToolOutputs",
    "beta.threads.runs.submitToolOutputsStream",
}
TOOL_OPTIONS = {"tools", "toolChoice", "tool_choice", "functions"}


@dataclass(frozen=True)
class Token:
    text: str
    kind: str
    line: int
    start: int


def lex(source: str) -> tuple[list[Token], list[tuple[int, str]]]:
    starts = [0, *(match.end() for match in NEWLINE.finditer(source))]
    tokens, comments = [], []
    for match in LEX.finditer(source):
        line = bisect.bisect_right(starts, match.start())
        if match.lastgroup == "comment":
            comments.extend((line + offset, part) for offset, part in enumerate(match[0].splitlines()))
        else:
            tokens.append(Token(match[0], match.lastgroup, line, match.start()))
    return tokens, comments


@dataclass(frozen=True)
class SDKRef:
    package: str
    member: str
    constructor: int | None = None
    external_options: frozenset[str] | None = None
    opaque_options: bool = False

    def select(self, suffix: str) -> "SDKRef":
        base = "" if self.member in {"*", "default"} else self.member
        return replace(self, member=".".join(part for part in (base, suffix) if part))


ResolveClient = Callable[[str, str], SDKRef | None]


class JavascriptScanner:
    def __init__(self, source: str, *, check_secrets: bool, resolve_client: ResolveClient | None = None):
        self.source = source
        self.check_secrets = check_secrets
        self.resolve_client = resolve_client
        self.local_clients: dict[str, SDKRef] = {}
        self.telemetry_calls: set[int] = set()
        self.group_parent: list[int | None] = []
        self.tokens, comments = lex(source)
        self.result = Analysis(comments=comments)
        self.pairs: dict[int, int] = {}
        self.group_starts: dict[int, int] = {}
        self.braces: dict[int, int] = {}
        self.imports: dict[str, tuple[str, str]] = {}
        self.bindings: dict[str, list[tuple[int, int, int]]] = {}
        self.binding_members: dict[tuple[str, int], str] = {}
        self.classes: set[int] = set()
        self.sdk_references = False
        self.model_calls: dict[int, int] = {}
        self.meaning_cache: dict[tuple[int, int, int], frozenset[str]] = {}
        self.provenance_budget = max(8192, 4 * len(self.tokens))
        self.functions: set[int] = set()
        self.named_functions: dict[str, list[int]] = {}
        self.route_duration = False
        self.trace_scopes: set[int | None] = set()
        self.scope_calls: dict[int | None, list[int]] = {}
        self.brace_parent: list[int | None] = []
        self.build_pairs()

    def at(self, index: int) -> str:
        return self.tokens[index].text if 0 <= index < len(self.tokens) else ""

    def raw(self, start: int, end: int) -> str:
        return " ".join(token.text for token in self.tokens[start:end])

    def build_pairs(self) -> None:
        stack: list[int] = []
        matching = {")": "(", "]": "[", "}": "{"}
        for index, token in enumerate(self.tokens):
            if token.text in {"(", "[", "{"}:
                stack.append(index)
            elif token.text in matching and stack and self.at(stack[-1]) == matching[token.text]:
                start = stack.pop()
                self.pairs[start] = index
                self.group_starts[index] = start
        for start, end in self.pairs.items():
            if self.at(start) == "{":
                self.braces[start] = end
        braces: list[int] = []
        groups: list[int] = []
        for index in range(len(self.tokens)):
            if groups and self.pairs[groups[-1]] == index:
                groups.pop()
            self.group_parent.append(groups[-1] if groups else None)
            if index in self.pairs:
                groups.append(index)
            if braces and self.braces[braces[-1]] == index:
                braces.pop()
            self.brace_parent.append(braces[-1] if braces else None)
            if index in self.braces:
                braces.append(index)

    def parts(self, start: int, end: int):
        """Yield top-level comma-separated ranges, with nested groups left intact."""
        first = start
        while start < end:
            current = self.at(start)
            if current == ",":
                if first < start:
                    yield first, start
                first = start + 1
            elif start in self.pairs:
                start = self.pairs[start]
            start += 1
        if first < end:
            yield first, end

    def fields(self, opening: int) -> dict[str, tuple[int, int]]:
        if self.at(opening) != "{" or opening not in self.pairs:
            return {}
        fields = {}
        for start, end in self.parts(opening + 1, self.pairs[opening]):
            key = self.at(start).strip("'\042")
            if self.at(start + 1) == ":":
                fields[key] = (start + 2, end)
            elif self.at(start + 1) == "(" and self.pairs.get(start + 1, end) + 1 < end:
                body = self.pairs[start + 1] + 1
                if self.at(body) == "{":
                    fields[key] = (start + 1, end)
            elif end == start + 1 and IDENTIFIER.fullmatch(key):
                fields[key] = (start, end)
        return fields

    def member(self, end: int) -> tuple[int, str]:
        index = end - 1
        if not IDENTIFIER.fullmatch(self.at(index)):
            return end, ""
        while self.at(index - 1) in {".", "?."} and IDENTIFIER.fullmatch(self.at(index - 2)):
            index -= 2
        return index, "".join(token.text.replace("?.", ".") for token in self.tokens[index:end])

    def collect(self) -> None:
        for index, token in enumerate(self.tokens):
            if token.text == "import":
                self.collect_import(index)
            if (
                token.text == "export"
                and self.at(index + 1) == "const"
                and self.at(index + 2) == "maxDuration"
                and self.at(index + 3) == "="
                and re.fullmatch(r"[1-9]\d*(?:\.\d+)?", self.at(index + 4))
            ):
                self.route_duration = True
            if token.text == "=" and self.at(index + 1) == "require":
                package = self.at(index + 3).strip("'\042")
                if package in {"node:child_process", "child_process"} and self.at(index + 2) == "(":
                    opening = self.group_starts.get(index - 1)
                    if opening is not None and self.at(opening) == "{":
                        for start, end in self.parts(opening + 1, index - 1):
                            local = self.at(end - 1)
                            self.imports[local] = package, self.at(start)
                    elif IDENTIFIER.fullmatch(self.at(index - 1)):
                        self.imports[self.at(index - 1)] = package, "*"
            if token.text == "=":
                self.collect_binding(index)
            if token.text == "require" and self.at(index + 1) == "(":
                self.sdk_references |= bool(js_family(self.at(index + 2).strip("'\042")))
            if token.text == "{" and index in self.braces:
                header = self.header(index)
                if re.search(r"\bclass(?:\s+[\w$]+)?(?:\s+extends\s+[^{}]+)?\s*$", header):
                    self.classes.add(index)
                if (
                    self.at(index - 1) == "=>"
                    or re.search(r"\bfunction\b", header)
                    or self.at(index - 1) == ")"
                    and self.brace_parent[index] in self.classes
                ):
                    self.functions.add(index)
                    definition = re.search(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(", header)
                    if definition:
                        self.named_functions.setdefault(definition[1], []).append(index)

    def collect_binding(self, index: int) -> None:
        start, target = self.member(index)
        if self.at(index - 2) == ":" and self.at(index - 4) in {"const", "let", "var"}:
            start, target = self.member(index - 2)
        if target and ("." not in target or target.startswith("this.")):
            if "." not in target and self.brace_parent[index] in self.classes:
                target = "this." + target
            names = {target: ""}
        elif (opening := self.group_starts.get(index - 1)) is not None and self.at(opening) == "{":
            if self.at(opening - 1) not in {"const", "let", "var"}:
                return
            names = {}
            for start, end in self.parts(opening + 1, index - 1):
                if end == start + 1 and IDENTIFIER.fullmatch(self.at(start)):
                    names[self.at(start)] = self.at(start)
                elif (
                    end == start + 3
                    and self.at(start + 1) == ":"
                    and IDENTIFIER.fullmatch(self.at(start + 2))
                ):
                    names[self.at(start + 2)] = self.at(start).strip("'\042")
        else:
            return
        if not names:
            return
        end = index + 1
        while end < len(self.tokens) and self.at(end) not in {";", "}", ","}:
            if self.tokens[end].line > self.tokens[index].line and self.at(end - 1) not in {
                ".",
                "=",
                "+",
                "await",
            }:
                if end > index + 1 and self.at(end) not in {"(", ".", "?.", "{", "[", "+"}:
                    break
            end = self.pairs.get(end, end) + 1
        for item, selected in names.items():
            self.bindings.setdefault(item, []).append((index, index + 1, end))
            if selected:
                self.binding_members[(item, index)] = selected

    def collect_import(self, index: int) -> None:
        cursor = index + 1
        if self.at(cursor) == "(":
            return
        if IDENTIFIER.fullmatch(self.at(cursor)) and self.at(cursor) not in {"type", "from"}:
            default = self.at(cursor)
            cursor += 1
        else:
            default = ""
        if self.at(cursor) == ",":
            cursor += 1
        names = []
        if self.at(cursor) == "{" and cursor in self.pairs:
            close = self.pairs[cursor]
            for start, end in self.parts(cursor + 1, close):
                if start < end and self.at(start) != "type":
                    names.append(
                        (
                            self.at(start + 2) if self.at(start + 1) == "as" else self.at(start),
                            self.at(start),
                        )
                    )
            cursor = close + 1
        elif self.at(cursor) == "*" and self.at(cursor + 1) == "as":
            names.append((self.at(cursor + 2), "*"))
            cursor += 3
        if self.at(cursor) != "from":
            return
        package = self.at(cursor + 1).strip("'\042")
        self.sdk_references |= bool(js_family(package))
        if default:
            names.append((default, "default"))
        for local, original in names:
            self.imports[local] = package, original
            if self.resolve_client and not js_family(package) and original != "*":
                ref = self.resolve_client(package, original)
                if ref is not None:
                    self.local_clients[local] = ref
                    self.sdk_references = True

    def header(self, start: int) -> str:
        left = start - 1
        while left >= max(0, start - 100) and self.at(left) not in {";", "{", "}"}:
            left -= 1
        return self.raw(left + 1, start)

    def enclosing(self, index: int) -> list[int]:
        blocks = []
        cursor = self.brace_parent[index]
        while cursor is not None:
            blocks.append(cursor)
            cursor = self.brace_parent[cursor]
        return blocks

    def scope(self, index: int) -> int | None:
        return next((start for start in self.enclosing(index) if start in self.functions), None)

    def class_at(self, index: int) -> int | None:
        return next((block for block in self.enclosing(index) if block in self.classes), None)

    def binding_entry(self, word: str, at: int) -> tuple[int, int, int] | None:
        entries = self.bindings.get(word)
        if not entries:
            return None
        before = bisect.bisect_left(entries, (at,))
        if word.startswith("this."):
            owner = self.class_at(at)
            if owner is not None:
                for entry in reversed(entries[:before]):
                    if self.class_at(entry[0]) == owner:
                        return entry
                return next(
                    (
                        entry
                        for entry in entries[before:]
                        if self.class_at(entry[0]) == owner
                        and (scope := self.scope(entry[0])) is not None
                        and re.search(r"\bconstructor\s*\(", self.header(scope))
                    ),
                    None,
                )
            return None
        for position in range(before - 1, -1, -1):
            assignment, start, end = entries[position]
            scope = self.scope(assignment)
            if scope is None or scope < at < self.braces[scope]:
                return assignment, start, end
        return None

    def binding(self, word: str, at: int) -> tuple[int, int] | None:
        entry = self.binding_entry(word, at)
        return entry[1:] if entry else None

    def handled(self, index: int) -> bool:
        return any(
            self.at(start - 1) == "try" and self.at(self.braces[start] + 1) == "catch"
            for start in self.enclosing(index)
        )

    def meaning(self, start: int, end: int, depth: int = 0) -> frozenset[str]:
        if depth >= 8 or start >= end:
            return frozenset()
        cache_key = (start, end, depth)
        if cache_key not in self.meaning_cache:
            if end - start > self.provenance_budget:
                self.result.limits.add("some JS/TS dataflow exceeded the per-file analysis budget")
                return frozenset()
            self.provenance_budget -= end - start
            self.meaning_cache[cache_key] = frozenset(self.resolve_meaning(start, end, depth))
        return self.meaning_cache[cache_key]

    def resolve_meaning(self, start: int, end: int, depth: int) -> set[str]:
        first = start + (self.at(start) == "await")
        call_index = first
        while call_index < end and (
            IDENTIFIER.fullmatch(self.at(call_index)) or self.at(call_index) == "."
        ):
            call_index += 1
        method = self.member(call_index)[1]
        if self.at(call_index) == "(" and self.pairs.get(call_index) == end - 1:
            if call_index in self.model_calls:
                return {"model"}
            if VALIDATE.search(method) and method != "JSON.parse":
                return set()
            if method.rsplit(".", 1)[-1] in RETRIEVAL_METHODS:
                return {"retrieval"}
        sources = set()
        tool_member = False
        for index in range(start, end):
            token = self.tokens[index]
            if index in self.model_calls:
                sources.add("model")
            if token.kind == "word":
                bound = None if self.at(index - 1) in {".", "?."} else self.binding(token.text, index)
                if bound:
                    sources.update(self.meaning(*bound, depth + 1))
                elif USER_NAME.fullmatch(token.text):
                    sources.add("user")
                elif RETRIEVAL.fullmatch(token.text):
                    sources.add("retrieval")
                if token.text in {"toolCalls", "tool_calls", "toolCall", "functionCall"}:
                    tool_member = True
            if token.kind == "string" and token.text.startswith("`"):
                for region in re.findall(r"\$\{([^{}]+)\}", token.text):
                    for identifier in re.findall(r"[\w$]+", region):
                        bound = self.binding(identifier, index)
                        if bound:
                            sources.update(self.meaning(*bound, depth + 1))
                        elif USER_NAME.fullmatch(identifier):
                            sources.add("user")
                        elif RETRIEVAL.fullmatch(identifier):
                            sources.add("retrieval")
        if "retrieval" in sources and re.search(
            r"\.\s*slice\s*\(\s*0\s*,\s*(?:\d+|[A-Za-z_$][\w$]*)\s*\)", self.raw(start, end)
        ):
            sources.discard("retrieval")
        if tool_member and "model" in sources:
            sources.add("tool")
        return sources

    def constant(self, start: int, end: int, depth: int = 0) -> str | None:
        if end != start + 1 or depth >= 6:
            return None
        token = self.tokens[start]
        if token.kind == "string" and not (token.text.startswith("`") and "${" in token.text):
            return token.text[1:-1].replace("\\\\", "\\")
        if token.kind == "word" and (bound := self.binding(token.text, start)):
            return self.constant(*bound, depth + 1)
        return None

    def static_args(self, start: int, end: int, depth: int = 0) -> list[str | None]:
        if depth >= 6:
            return []
        if self.at(start) == "[" and self.pairs.get(start) == end - 1:
            return [self.constant(*part) for part in self.parts(start + 1, end - 1)]
        if end == start + 1 and (bound := self.binding(self.at(start), start)):
            return self.static_args(*bound, depth + 1)
        return []

    def cli_origin(self, key: str, index: int) -> str:
        root, _, method = key.partition(".")
        package, imported = self.imports.get(root, ("", ""))
        launcher = method or imported
        if package not in {"node:child_process", "child_process"} or launcher not in NODE_LAUNCHERS:
            return ""
        parts = list(self.parts(index + 1, self.pairs[index]))
        if not parts:
            return ""
        executable = self.constant(*parts[0])
        if not executable:
            return ""
        if launcher in {"exec", "execSync"}:
            return provider_for_argv(command_words(executable))
        return provider_for_argv([executable, *(self.static_args(*parts[1]) if len(parts) > 1 else [])])

    def model_http_request(self, key: str, index: int) -> bool:
        if key not in {"fetch", "globalThis.fetch"}:
            return False
        args = list(self.parts(index + 1, self.pairs[index]))
        generation_endpoints = {
            "https://api.openai.com/v1/realtime/calls",
            "https://api.openai.com/v1/chat/completions",
            "https://api.openai.com/v1/responses",
            "https://api.anthropic.com/v1/messages",
        }
        if len(args) < 2 or self.constant(*args[0]) not in generation_endpoints:
            return False
        method = self.fields(args[1][0]).get("method")
        return bool(method and self.constant(*method) == "POST")

    def check_transport(self, index: int, transport: str) -> None:
        line = self.tokens[self.model_calls[index]].line
        self.result.transports[line] = transport
        arguments = list(self.parts(index + 1, self.pairs[index]))
        if not any(self.present(self.fields(start), TIMEOUT) for start, _ in arguments[1:]):
            self.result.add("PC001", line)

    def sdk_reference(self, key: str, index: int, depth: int = 0) -> SDKRef | None:
        if depth >= 8 or not key:
            return None
        parts = key.split(".")
        width = 2 if parts[0] == "this" and len(parts) > 1 else 1
        root, suffix = ".".join(parts[:width]), ".".join(parts[width:])
        if entry := self.binding_entry(root, index):
            assignment, start, end = entry
            ref = self.sdk_expression(start, end, depth + 1)
            if ref is None:
                return None
            selected = self.binding_members.get((root, assignment))
            if selected:
                ref = ref.select(selected)
        else:
            package, imported = self.imports.get(root, ("", ""))
            ref = SDKRef(package, imported) if js_family(package) else self.local_clients.get(root)
        return ref.select(suffix) if ref and suffix else ref

    def sdk_expression(self, start: int, end: int, depth: int) -> SDKRef | None:
        if depth >= 8 or start >= end:
            return None
        if self.at(start) == "await":
            start += 1
        constructed = self.at(start) == "new"
        if constructed:
            start += 1
        cursor = start + 1
        while (
            cursor + 1 < end
            and self.at(cursor) in {".", "?."}
            and IDENTIFIER.fullmatch(self.at(cursor + 1))
        ):
            cursor += 2
        _, key = self.member(cursor)
        if self.at(cursor) == "(" and cursor in self.pairs and self.pairs[cursor] < end:
            close = self.pairs[cursor]
            if key in {"require", "module.require"} and close == cursor + 2:
                package = self.at(cursor + 1).strip("'\042")
                ref = SDKRef(package, "*") if js_family(package) else None
            else:
                ref = self.sdk_reference(key, cursor, depth + 1)
                if ref is None:
                    ref = self.sdk_factory(key, cursor, depth + 1)
                elif (
                    valid_client(js_family(ref.package), ref.member.rsplit(".", 1)[-1], javascript=True)
                    and constructed
                ):
                    ref = SDKRef(ref.package, "", cursor)
                elif (
                    ref.member.rsplit(".", 1)[-1] == "getGenerativeModel"
                    and js_family(ref.package) == "google"
                    and ref.constructor is not None
                ):
                    ref = SDKRef(ref.package, "", ref.constructor)
                else:
                    return None
            suffix = self.raw(close + 1, end).replace(" ", "")
            return ref.select(suffix[1:]) if ref and suffix.startswith(".") else ref
        return self.sdk_reference(key, cursor, depth + 1) if cursor == end else None

    def sdk_factory(self, key: str, index: int, depth: int) -> SDKRef | None:
        if self.binding_entry(key, index) or key in self.imports or depth >= 8:
            return None
        for block in self.named_functions.get(key, ()):
            parent = self.scope(block)
            if parent is not None and not parent < index < self.braces[parent]:
                continue
            returned = []
            for token in range(block + 1, self.braces[block]):
                if self.at(token) != "return" or self.scope(token) != block:
                    continue
                start = token + 1
                end = start
                while self.at(end) not in {";", "}", ""} and (
                    self.tokens[end].line == self.tokens[token].line or self.at(end) in {".", "?."}
                ):
                    end = self.pairs.get(end, end) + 1
                returned.append(self.sdk_expression(start, end, depth))
            if returned and (first := returned[0]) and first.constructor is not None:
                if all(
                    ref and ref.package == first.package and ref.member == first.member
                    for ref in returned
                ):
                    return first
        return None

    def model_origin(self, key: str, index: int) -> SDKRef | None:
        if not self.sdk_references:
            return None
        start, _ = self.member(index)
        ref = self.sdk_reference(key, index)
        if ref is None and self.at(start - 1) == ".":
            opening = self.group_starts.get(start - 2)
            if opening is not None and self.at(opening) == "(":
                beginning, _ = self.member(opening)
                if self.at(beginning - 1) == "new":
                    beginning -= 1
                instance = self.sdk_expression(beginning, start - 1, 0)
                if instance:
                    ref = instance.select(key)
        if ref is None:
            return None
        family = js_family(ref.package)
        methods = METHODS.get(family, set())
        if family == "openai":
            methods = methods | ASSISTANT_RUNS
        if ref.member in methods and (
            ref.constructor is not None
            or ref.external_options is not None
            or family in {"vercel", "ollama", "langchain", "litellm", "openai", "anthropic"}
        ):
            return ref
        return None

    def present(self, options: dict[str, tuple[int, int]], choices: set[str]) -> bool:
        return any(
            self.raw(*value) not in {"undefined", "null", "false"}
            for key, value in options.items()
            if key in choices
        )

    def gateway_fallback(self, options: dict[str, tuple[int, int]]) -> bool:
        provider_options = options.get("providerOptions")
        if provider_options is None:
            return False
        start, end = provider_options
        for index in range(start, end - 2):
            if self.at(index).strip("'\042") == "gateway" and self.at(index + 1) == ":":
                if self.present(self.fields(index + 2), {"order", "models"}):
                    return True
        return False

    def route_deadline(self, index: int) -> bool:
        return self.route_duration and any(
            HTTP.search(self.header(block)) for block in self.enclosing(index) if block in self.functions
        )

    def instruction_input(self, start: int, end: int, depth: int = 0) -> bool:
        if start >= end or depth >= 7:
            return False
        if end == start + 1 and (bound := self.binding(self.at(start), start)):
            return self.instruction_input(*bound, depth + 1)
        root = start + (self.at(start) == "await")
        while root + 1 < end and self.at(root + 1) in {".", "?."}:
            root += 2
        opening = root + 1
        if self.pairs.get(opening) == end - 1 and self.at(opening) == "(":
            key = self.at(root)
            # An opaque prompt builder can select trusted definitions instead of
            # forwarding its arguments. Only known value-preserving calls count here.
            if key not in {"String", "toString", "trim", "slice", "substring", "join", "json", "text"}:
                return False
        return "user" in self.meaning(start, end)

    def check_message_roles(self, start: int, end: int, depth: int = 0) -> None:
        if start >= end or depth >= 7:
            return
        first = self.at(start)
        if first == "...":
            self.check_message_roles(start + 1, end, depth + 1)
        elif end == start + 1 and IDENTIFIER.fullmatch(first):
            if bound := self.binding(first, start):
                self.check_message_roles(*bound, depth + 1)
        elif self.pairs.get(start) == end - 1 and first == "[":
            for item in self.parts(start + 1, end - 1):
                self.check_message_roles(*item, depth + 1)
        elif self.pairs.get(start) == end - 1 and first == "{":
            fields = self.fields(start)
            role = fields.get("role")
            content = fields.get("content") or fields.get("text")
            if role and content and self.constant(*role) in {"system", "developer"}:
                if self.instruction_input(*content):
                    self.result.add("PC006", self.tokens[start].line)

    def check_model(self, index: int, ref: SDKRef) -> None:
        package, method, constructor = ref.package, ref.member, ref.constructor
        line = self.tokens[self.model_calls[index]].line
        opening = index + 1
        end = self.pairs[index]
        assistant_run = package == "openai" and method in ASSISTANT_RUNS
        if assistant_run:
            local = {}
            for start, _ in self.parts(opening, end):
                local.update(self.fields(start))
        else:
            local = self.fields(opening)
        options = {**self.fields(constructor + 1 if constructor is not None else -1), **local}
        for field in ("config", "httpOptions", "options"):
            if field in local:
                options.update(self.fields(local[field][0]))
        if package == "ai":
            for kind in ("experimental_telemetry", "telemetry"):
                if kind in options and self.present(self.fields(options[kind][0]), {"isEnabled"}):
                    self.telemetry_calls.add(index)
        if TOOL_OPTIONS & options.keys():
            self.result.breakpoint_stages.add("tools")
        if "stopWhen" in options or "maxSteps" in options:
            self.result.breakpoint_stages.add("agent-loop")
        safe_edit = (
            package == "ai"
            and opening in self.pairs
            and self.at(opening) == "{"
            and self.pairs[opening] == end - 1
            and all(
                self.at(start) != "..." and self.at(start) != "["
                for start, _ in self.parts(opening + 1, end - 1)
            )
        )
        inherited = (ref.external_options or frozenset()) - options.keys()

        def configured(keys: set[str]) -> bool:
            return self.present(options, keys) or bool(keys & inherited)

        for rule_id, keys, text in (
            ("PC001", TIMEOUT, "abortSignal: AbortSignal.timeout(30000)"),
            ("PC002", RETRY, "maxRetries: 2"),
            ("PC003", TOKENS, "maxOutputTokens: 512"),
        ):
            if assistant_run and rule_id == "PC003" and ".submitToolOutputs" in method:
                continue
            patch = None
            if safe_edit and not keys & options.keys():
                insert = opening + 1
                token = self.tokens[insert]
                line_start = (
                    max(self.source.rfind("\n", 0, token.start), self.source.rfind("\r", 0, token.start))
                    + 1
                )
                indent = self.source[line_start : token.start]
                if self.at(insert) == "}":
                    suffix = ""
                elif not indent.strip():
                    newline = newline_at(self.source, token.start)
                    suffix = "," + newline + indent
                else:
                    suffix = ", "
                patch = (token.start, text + suffix)
            bounded_route = rule_id == "PC001" and self.route_deadline(index)
            known = bounded_route or configured(keys)
            self.result.option(rule_id, line, not (known or ref.opaque_options), patch, verified=known)
        model = next((self.raw(*value) for key, value in options.items() if key in MODEL), "")
        moving = any(
            MOVING.search(token.strip("'\042")) for token in re.findall(r"""['"][^'"]+['"]""", model)
        )
        fallback = configured(FALLBACK) or self.gateway_fallback(options)
        if not assistant_run and (moving or not (fallback or ref.opaque_options)):
            self.result.add("PC014", line)
        if method in {
            "streamText",
            "streamObject",
            "stream",
            "generateContentStream",
            "responses.stream",
            "beta.threads.runs.stream",
            "beta.threads.runs.submitToolOutputsStream",
        } or ("stream" in options and self.raw(*options["stream"]) == "true"):
            self.result.option(
                "PC010", line, not (self.present(options, {"onError"}) or self.handled(index))
            )
        for key, (start, finish) in local.items():
            if key in {"messages", "input", "contents"}:
                self.check_message_roles(start, finish)
            if key in {
                "system",
                "systemPrompt",
                "systemInstruction",
                "developerPrompt",
                "instructions",
            } and self.instruction_input(start, finish):
                self.result.add("PC006", line)
            if key in {"system", "prompt", "messages", "input", "contents", "instructions"}:
                if "retrieval" in self.meaning(start, finish):
                    self.result.add("PC015", line)
        if self.at(opening) != "{" and "retrieval" in self.meaning(opening, end):
            self.result.add("PC015", line)

    def check_call(self, index: int, key: str) -> None:
        is_json = key == "JSON.parse"
        is_sink = index not in self.model_calls and bool(SINK.search(key))
        receiver, _, method = key.rpartition(".")
        is_tool = method in TOOL_CALLS or (
            method in {"invoke", "run"}
            and receiver.rsplit(".", 1)[-1] in {"tool", "selectedTool", "functionTool"}
        )
        if not (is_json or is_sink or is_tool):
            return
        args = list(self.parts(index + 1, self.pairs[index]))
        if not args:
            return
        first = self.meaning(*args[0]) if is_json or is_sink else frozenset()
        line = self.tokens[self.member(index)[0]].line
        if is_json and "model" in first:
            self.result.considered.add("PC004")
        if is_json and "model" in first and not self.handled(index):
            nested_in_validation = False
            for start in range(max(0, index - 10), index):
                if self.at(start) == "(" and self.pairs.get(start, -1) > self.pairs[index]:
                    outer = self.member(start)[1]
                    if outer != "JSON.parse" and VALIDATE.search(outer):
                        nested_in_validation = True
                        break
            if not nested_in_validation:
                self.result.add("PC004", line)
        if is_sink and "model" in first:
            self.result.add("PC007", line)
        if is_tool:
            if any("tool" in self.meaning(start, end) for start, end in args):
                self.result.breakpoint_stages.add("tools")
                self.result.add("PC005", line)

    def loop_condition(self, opening: int) -> tuple[int, int] | None:
        params = self.group_starts.get(opening - 1)
        if params is None or self.at(params) != "(":
            return None
        key = self.at(params - 1)
        if key in {"for", "while"} or (key == "await" and self.at(params - 2) == "for"):
            return params + 1, opening - 1
        return None

    def finite_loop_input(self, start: int, end: int, body: str) -> bool:
        for token in range(start, end):
            if self.at(token) not in {"of", "in"}:
                continue
            value = token + 1
            if self.at(value) == "[" and self.pairs.get(value) == end - 1:
                return True
            name = self.at(value)
            if end != value + 1 or not IDENTIFIER.fullmatch(name):
                return False
            bound = self.binding(name, value)
            return bool(
                bound
                and self.at(bound[0]) == "["
                and self.pairs.get(bound[0]) == bound[1] - 1
                and not re.search(rf"\b{re.escape(name)}\s*\.\s*(?:push|unshift|splice)\s*\(", body)
            )
        return False

    def finish_scopes(self) -> None:
        for scope, calls in self.scope_calls.items():
            line = self.tokens[self.model_calls[calls[0]]].line
            if scope in self.trace_scopes or all(call in self.telemetry_calls for call in calls):
                self.result.passed.add("PC012")
            else:
                untraced = next(call for call in calls if call not in self.telemetry_calls)
                self.result.add("PC012", self.tokens[self.model_calls[untraced]].line)
            if scope is not None and HTTP.search(self.header(scope)):
                code = [
                    token.text
                    for token in self.tokens[scope + 1 : self.braces[scope]]
                    if token.kind == "word"
                ]
                self.result.option(
                    "PC013",
                    line,
                    not any(BUDGET.search(word) for word in code + self.header(scope).split()),
                )
            for call in calls:
                for block in self.enclosing(call):
                    span = self.loop_condition(block)
                    if span is None:
                        continue
                    condition = self.raw(*span)
                    body = self.raw(block + 1, self.braces[block])
                    explicit_bound = LOOP_BUDGET.search(condition) or re.search(
                        r"[<>]=?\s*\d+", condition
                    )
                    guard = any(
                        LOOP_BUDGET.search(check)
                        for check in re.findall(
                            r"\bif\s*\(([^()]*)\)\s*(?:\{\s*)?(?:break|return)\b", body
                        )
                    )
                    finite = explicit_bound or guard or self.finite_loop_input(*span, body)
                    header = self.group_starts[block - 1]
                    if self.at(header - 1) == "while" or not finite or LOOP_BUDGET.search(condition):
                        self.result.breakpoint_stages.add("agent-loop")
                    if not finite:
                        self.result.add("PC009", self.tokens[block].line)

    def hint_context(self, index: int) -> bool:
        current = index
        for _ in range(8):
            if self.at(current - 1) in {"=", ":"}:
                name = self.at(current - 2).strip("'\042")
                if self.at(current - 3) == "-":
                    name = self.at(current - 4) + "-" + name
                if is_hint_field(name):
                    return True
            if self.at(current - 1) == ">":
                # Quoted JSX text and JSX expression children.
                opening = re.search(
                    r"<[A-Za-z][\w.$:-]*(?:\s[^<>]*)?>\s*$",
                    self.source[max(0, self.tokens[current].start - 400) : self.tokens[current].start],
                )
                if opening:
                    return True
            parent = self.group_parent[current]
            if parent is None:
                break
            if self.at(parent) == "(":
                callee = self.member(parent)[1].rsplit(".", 1)[-1]
                if callee.lower() in TRANSLATION_CALLS:
                    return True
            current = parent
        return False

    def hint_only_binding(self, index: int) -> bool:
        if self.at(index - 1) != "=":
            return False
        variable = index - 4 if self.at(index - 3) == ":" else index - 2
        identifier = self.at(variable)
        if (
            self.at(variable - 1) not in {"const", "let", "var"}
            or self.at(variable - 2) == "export"
            or not IDENTIFIER.fullmatch(identifier)
        ):
            return False
        uses = [
            position
            for position in range(index + 1, len(self.tokens))
            if self.at(position) == identifier
            and self.at(position - 1) not in {".", "?."}
            and self.binding(identifier, position) == (index, index + 1)
        ]
        return bool(uses) and all(self.hint_context(position) for position in uses)

    def run(self) -> Analysis:
        self.collect()
        calls = {}
        for index, token in enumerate(self.tokens):
            if self.check_secrets and token.kind == "string" and has_secret(token.text):
                if not (self.hint_context(index) or self.hint_only_binding(index)):
                    self.result.add("PC008", token.line)
            if token.text != "(" or index not in self.pairs:
                continue
            start, key = self.member(index)
            if not key:
                bracket = self.group_starts.get(index - 1)
                if bracket is None or self.at(bracket) != "[" or not self.member(bracket)[1]:
                    continue
                calls[index] = "", "", None
                continue
            if key.rsplit(".", 1)[-1] in RETRIEVAL_METHODS:
                self.result.breakpoint_stages.add("retrieval")
            if LOG.search(key):
                self.trace_scopes.add(self.scope(index))
            ref = self.model_origin(key, index)
            package = ref.package if ref else ""
            if not package and self.cli_origin(key, index):
                package = "cli"
            if not package and self.model_http_request(key, index):
                package = "http"
            if package:
                self.model_calls[index] = start
                self.result.model_lines.append(self.tokens[start].line)
                self.scope_calls.setdefault(self.scope(index), []).append(index)
            calls[index] = key, package, ref
        for index, (key, package, ref) in calls.items():
            if package in {"cli", "http"}:
                self.check_transport(index, package)
            elif ref is not None:
                self.check_model(index, ref)
            if key:
                self.check_call(index, key)
            elif any(
                "tool" in self.meaning(start, end)
                for start, end in self.parts(index + 1, self.pairs[index])
            ):
                self.result.add("PC005", self.tokens[index].line)
        self.finish_scopes()
        return self.result


def exported_clients(source: str) -> dict[str, SDKRef]:
    scanner = JavascriptScanner(source, check_secrets=False)
    scanner.collect()
    result = {}
    for index, token in enumerate(scanner.tokens):
        if token.text != "export" or scanner.group_parent[index] is not None:
            continue
        name = scanner.at(index + 2)
        if scanner.at(index + 1) == "const" and IDENTIFIER.fullmatch(name):
            bindings = scanner.bindings.get(name, ())
            if len(bindings) != 1 or bindings[0][0] != index + 3:
                continue
            _, start, end = bindings[0]
            ref = scanner.sdk_expression(start, end, 0)
        else:
            continue
        if not ref or ref.constructor is None or ref.member:
            continue
        opening = ref.constructor + 1
        closing = scanner.pairs[ref.constructor]
        fields = scanner.fields(opening)
        opaque = opening != closing and (
            scanner.pairs.get(opening) != closing - 1
            or any(
                scanner.at(part) in {"...", "["} for part, _ in scanner.parts(opening + 1, closing - 1)
            )
        )
        present = frozenset(key for key in fields if scanner.present(fields, {key}))
        result[name] = replace(ref, constructor=None, external_options=present, opaque_options=opaque)
    return result


def analyze_javascript(
    source: str, *, check_secrets: bool = True, resolve_client: ResolveClient | None = None
) -> Analysis:
    return JavascriptScanner(source, check_secrets=check_secrets, resolve_client=resolve_client).run()
