"""Bounded static resolution of Python commands and subprocess wrappers."""

import ast
import ntpath
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .cli_patterns import PYTHON_LAUNCHERS, cli_executable, command_words, provider_for_argv

Value = str | int | tuple["Value", ...] | list["Value"] | None
Arguments = tuple[list[Value], dict[str, Value]]
Resolve = Callable[[str, Arguments, int, "Fuel"], Value]
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
MAX_ARGS = 64
MAX_DEPTH = 8


def dotted(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = dotted(node.value)
        return f"{head}.{node.attr}" if head else ""
    return ""


def import_names(node: ast.Import | ast.ImportFrom, package: str) -> dict[str, str]:
    if isinstance(node, ast.Import):
        return {
            entry.asname or entry.name.split(".")[0]: entry.name
            if entry.asname
            else entry.name.split(".")[0]
            for entry in node.names
        }
    module = node.module or ""
    if node.level:
        package_parts = package.split(".") if package else []
        if node.level > len(package_parts):
            return {}
        parents = package_parts[: len(package_parts) - node.level + 1]
        module = ".".join([*parents, *([module] if module else [])])
    if not module:
        return {}
    return {entry.asname or entry.name: f"{module}.{entry.name}" for entry in node.names}


def provider(value: Value) -> str:
    if isinstance(value, str):
        return provider_for_argv(command_words(value))
    if isinstance(value, (list, tuple)):
        return provider_for_argv([item if isinstance(item, str) else None for item in value])
    return ""


def local_nodes(node: ast.AST) -> Iterable[ast.AST]:
    yield node
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (*FUNCTIONS, ast.ClassDef, ast.Lambda)):
            yield from local_nodes(child)


def assignments(nodes: Iterable[ast.AST]) -> dict[str, ast.AST]:
    result = {}
    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if key := dotted(target):
                    result[key] = node.value
        elif isinstance(node, ast.AnnAssign) and node.value and (key := dotted(node.target)):
            result[key] = node.value
    return result


@dataclass
class Fuel:
    remaining: int = 512


@dataclass
class CommandFrame:
    lookup: Callable[[str], Value]
    qualified: Callable[[str], str]
    resolve: Resolve
    depth: int = 0
    fuel: Fuel = field(default_factory=Fuel)

    def expand(self, nodes: list[ast.expr], level: int = 0) -> list[Value]:
        values: list[Value] = []
        for node in nodes[:MAX_ARGS]:
            if isinstance(node, ast.Starred):
                spread = self.value(node.value, level + 1)
                values.extend(spread if isinstance(spread, (list, tuple)) else [None])
            else:
                values.append(self.value(node, level + 1))
            if len(values) >= MAX_ARGS:
                break
        return values[:MAX_ARGS]

    def value(self, node: ast.AST | None, level: int = 0) -> Value:
        if node is None or level >= 18 or self.fuel.remaining <= 0:
            return None
        self.fuel.remaining -= 1
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, (str, int)) else None
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self.lookup(dotted(node))
        if isinstance(node, (ast.List, ast.Tuple)):
            items = self.expand(node.elts, level)
            return items if isinstance(node, ast.List) else tuple(items)
        if isinstance(node, ast.Await):
            return self.value(node.value, level + 1)
        if isinstance(node, ast.IfExp):
            verdict = self.truth(node.test, level + 1)
            if verdict is not None:
                return self.value(node.body if verdict else node.orelse, level + 1)
            return self.prefer(self.value(node.body, level + 1), self.value(node.orelse, level + 1))
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            values = (self.value(item, level + 1) for item in node.values[:MAX_ARGS])
            return next((item for item in values if item), None)
        if isinstance(node, ast.BinOp):
            left = self.value(node.left, level + 1)
            right = self.value(node.right, level + 1)
            if isinstance(node.op, ast.Add):
                return self.concatenate(left, right)
            if isinstance(node.op, ast.Div) and isinstance(right, str):
                return ntpath.join(left, right) if isinstance(left, str) else right
        if isinstance(node, ast.Subscript):
            sequence = self.value(node.value, level + 1)
            key = self.value(node.slice, level + 1)
            if isinstance(sequence, (list, tuple)) and isinstance(key, int):
                if -len(sequence) <= key < len(sequence):
                    return sequence[key]
        if isinstance(node, ast.JoinedStr):
            parts = []
            for part in node.values[:MAX_ARGS]:
                item = self.value(
                    part.value if isinstance(part, ast.FormattedValue) else part, level + 1
                )
                if not isinstance(item, (str, int)):
                    break
                parts.append(str(item))
            return "".join(parts) or None
        if isinstance(node, ast.Call):
            return self.call(node, level)
        return None

    def truth(self, node: ast.AST, level: int = 0) -> bool | None:
        if level >= 18 or self.fuel.remaining <= 0:
            return None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            result = self.truth(node.operand, level + 1)
            return None if result is None else not result
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left = self.value(node.left, level + 1)
            right = self.value(node.comparators[0], level + 1)
            if isinstance(left, (str, int)) and isinstance(right, (str, int)):
                if isinstance(node.ops[0], ast.Eq):
                    return left == right
                if isinstance(node.ops[0], ast.NotEq):
                    return left != right
            return None
        value = self.value(node, level + 1)
        return bool(value) if value is not None else None

    def call(self, node: ast.Call, level: int) -> Value:
        key = self.qualified(dotted(node.func))
        arguments = node.args
        if key == "asyncio.to_thread" and arguments:
            key = self.qualified(dotted(arguments[0]))
            arguments = arguments[1:]
        if not key:
            return None
        args = self.expand(arguments, level)
        kwargs = {kw.arg: self.value(kw.value, level + 1) for kw in node.keywords if kw.arg}
        if key in {
            "shutil.which",
            "str",
            "pathlib.Path",
            "os.fspath",
            "os.path.abspath",
            "os.path.realpath",
        }:
            first = args[0] if args else kwargs.get("cmd")
            return first if isinstance(first, str) else None
        if key in {"list", "tuple"}:
            if args and not isinstance(args[0], (list, tuple)):
                return None
            values = args[0] if args else ()
            return list(values) if key == "list" else tuple(values)
        if key == "os.path.join" and args and all(isinstance(item, str) for item in args):
            return ntpath.join(*args)
        return (
            self.resolve(key, (args, kwargs), self.depth + 1, self.fuel)
            if self.depth < MAX_DEPTH
            else None
        )

    @staticmethod
    def concatenate(left: Value, right: Value) -> Value:
        if isinstance(left, (list, tuple)) and isinstance(right, (list, tuple)):
            combined = (*left, *right)[:MAX_ARGS]
            return list(combined) if isinstance(left, list) else combined
        if isinstance(left, str) and isinstance(right, str):
            return (left + right)[:8192]
        return None

    @staticmethod
    def prefer(first: Value, second: Value) -> Value:
        if first is None or (not provider(first) and provider(second)):
            return second
        return first

    def assign(self, target: ast.AST, value: Value, store: dict[str, Value]) -> None:
        if key := dotted(target):
            store[key] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for index, item in enumerate(target.elts):
                entry = value[index] if isinstance(value, (list, tuple)) and index < len(value) else None
                self.assign(item, entry, store)
        elif isinstance(target, ast.Subscript):
            sequence = self.value(target.value)
            index = self.value(target.slice)
            if (
                isinstance(sequence, list)
                and isinstance(index, int)
                and -len(sequence) <= index < len(sequence)
            ):
                sequence[index] = value

    def augment(self, node: ast.AugAssign, store: dict[str, Value]) -> None:
        left = self.value(node.target)
        right = self.value(node.value)
        if isinstance(node.op, ast.Add) and isinstance(left, list) and isinstance(right, (list, tuple)):
            left.extend(right[: max(0, MAX_ARGS - len(left))])
        else:
            result = self.concatenate(left, right) if isinstance(node.op, ast.Add) else None
            self.assign(node.target, result, store)

    def mutate(self, node: ast.Call) -> None:
        if not isinstance(node.func, ast.Attribute):
            return
        method = node.func.attr
        if method not in {"append", "extend", "insert", "clear", "pop", "remove"}:
            return
        sequence = self.lookup(dotted(node.func.value))
        if not isinstance(sequence, list):
            return
        if method == "clear" and not node.args:
            sequence.clear()
        elif method == "pop":
            index = self.value(node.args[0]) if node.args else -1
            if isinstance(index, int) and -len(sequence) <= index < len(sequence):
                sequence.pop(index)
        elif method == "remove" and node.args:
            item = self.value(node.args[0])
            if item in sequence:
                sequence.remove(item)
        elif method == "append" and node.args and len(sequence) < MAX_ARGS:
            sequence.append(self.value(node.args[0]))
        elif method == "extend" and node.args:
            items = self.value(node.args[0])
            if isinstance(items, (list, tuple)):
                sequence.extend(items[: max(0, MAX_ARGS - len(sequence))])
            elif len(sequence) < MAX_ARGS:
                sequence.append(None)
        elif method == "insert" and len(node.args) >= 2 and len(sequence) < MAX_ARGS:
            index = self.value(node.args[0])
            if isinstance(index, int):
                sequence.insert(index, self.value(node.args[1]))


def forwarded_values(
    function: ast.FunctionDef | ast.AsyncFunctionDef, args: Arguments
) -> dict[str, Value]:
    supplied, keywords = args
    positional = [arg.arg for arg in (*function.args.posonlyargs, *function.args.args)]
    if positional and positional[0] in {"self", "cls"}:
        positional = positional[1:]
    frame = {
        param: keywords.get(param)
        for param in (*positional, *(arg.arg for arg in function.args.kwonlyargs))
    }
    frame.update(zip(positional, supplied))
    if function.args.vararg:
        frame[function.args.vararg.arg] = tuple(supplied[len(positional) :])
    return frame


class CommandSummaries:
    def __init__(self, tree: ast.Module, package: str = "", *, transports: bool = False):
        self.package = package
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.transports: dict[str, tuple[tuple[int, bool], ...]] = {}
        self.imports: dict[str, str] = {}
        self.globals: dict[str, ast.expr] = {}
        for item in tree.body:
            if isinstance(item, (ast.Import, ast.ImportFrom)):
                self.imports.update(import_names(item, package))
            if isinstance(item, FUNCTIONS):
                self.functions[item.name] = item
            elif isinstance(item, ast.ClassDef):
                methods = [node for node in item.body if isinstance(node, FUNCTIONS)]
                for member in methods:
                    self.functions[f"{item.name}.{member.name}"] = member
                if transports:
                    injected = self.injected_launchers(methods)
                    for method in methods:
                        self.record_transport(
                            method, f"{item.name}.{method.name}", injected, method=True
                        )
            elif isinstance(item, (ast.Assign, ast.AnnAssign)):
                self.globals.update(assignments((item,)))
        if transports:
            for key, function in self.functions.items():
                if "." not in key:
                    self.record_transport(function, key, set())

    def qualified(self, key: str) -> str:
        root, dot, rest = key.partition(".")
        return self.imports.get(root, root) + dot + rest

    def resolve(self, key: str, args: Arguments, depth: int, fuel: Fuel, external: Resolve) -> Value:
        if depth > MAX_DEPTH or (function := self.functions.get(key)) is None:
            return None
        values = forwarded_values(function, args)
        imports = self.imports.copy()

        global_values: dict[str, Value] = {}

        def global_value(name: str) -> Value:
            if name in global_values:
                return global_values[name]
            if (expression := self.globals.get(name)) is None:
                return None
            # Mark the name before walking its expression to stop cycles.
            global_values[name] = None
            global_values[name] = global_frame.value(expression)
            return global_values[name]

        def lookup(name: str) -> Value:
            return values[name] if name in values else global_value(name)

        def qualify(name: str) -> str:
            if name.startswith("self.") and "." in key:
                return key.split(".")[0] + name[4:]
            root, dot, rest = name.partition(".")
            return imports.get(root, root) + dot + rest

        def invoke(name: str, forwarded: Arguments, nested: int, budget: Fuel) -> Value:
            if name in self.functions:
                return self.resolve(name, forwarded, nested, budget, external)
            return external(name, forwarded, nested, budget)

        global_frame = CommandFrame(global_value, self.qualified, invoke, depth, fuel)
        frame = CommandFrame(lookup, qualify, invoke, depth, fuel)
        positional = [arg.arg for arg in (*function.args.posonlyargs, *function.args.args)]
        defaults = dict(zip(reversed(positional), reversed(function.args.defaults)))
        defaults.update(
            {
                arg.arg: default
                for arg, default in zip(function.args.kwonlyargs, function.args.kw_defaults)
                if default is not None
            }
        )
        given = set(args[1]) | set(
            [param for param in positional if param not in {"self", "cls"}][: len(args[0])]
        )
        for param, default in defaults.items():
            if param not in given:
                values[param] = global_frame.value(default)

        def walk(body: list[ast.stmt], depth: int = 0, hint: str = "") -> tuple[bool, Value]:
            if depth >= 8:
                return False, None
            for statement in body[:128]:
                if frame.fuel.remaining <= 0:
                    break
                frame.fuel.remaining -= 1
                if isinstance(statement, ast.Return):
                    result = frame.value(statement.value)
                    if hint and isinstance(result, (list, tuple)) and result and result[0] is None:
                        candidate = [hint, *result[1:]]
                        if provider(candidate):
                            result = candidate
                    return True, result
                if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                    result = frame.value(statement.value)
                    targets = (
                        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                    )
                    for target in targets:
                        frame.assign(target, result, values)
                elif isinstance(statement, ast.AugAssign):
                    frame.augment(statement, values)
                elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                    frame.mutate(statement.value)
                elif isinstance(statement, (ast.Import, ast.ImportFrom)):
                    imports.update(import_names(statement, self.package))
                elif isinstance(statement, ast.If):
                    verdict = frame.truth(statement.test)
                    if verdict is not None:
                        returned, result = walk(
                            statement.body if verdict else statement.orelse, depth + 1, hint
                        )
                        if returned:
                            return True, result
                        continue
                    inferred = ""
                    if (
                        isinstance(statement.test, ast.Compare)
                        and dotted(statement.test.left) == "self.provider"
                        and len(statement.test.ops) == 1
                        and isinstance(statement.test.ops[0], ast.Eq)
                    ):
                        word = frame.value(statement.test.comparators[0])
                        inferred = cli_executable(word if isinstance(word, str) else None)
                    returned, result = walk(statement.body, depth + 1, inferred or hint)
                    if returned and result is not None:
                        return True, result
                    if statement.orelse:
                        returned, result = walk(statement.orelse, depth + 1, hint)
                        if returned and result is not None:
                            return True, result
                elif isinstance(statement, (ast.Try, ast.TryStar, ast.With, ast.AsyncWith)):
                    returned, result = walk(statement.body, depth + 1, hint)
                    if returned:
                        return True, result
            return False, None

        return walk(function.body)[1]

    def injected_launchers(self, methods: list) -> set[str]:
        init = next((item for item in methods if item.name == "__init__"), None)
        if init is None:
            return set()
        params = [*init.args.posonlyargs, *init.args.args]
        defaults = {
            arg.arg: default for arg, default in zip(reversed(params), reversed(init.args.defaults))
        }
        defaults.update(
            {arg.arg: default for arg, default in zip(init.args.kwonlyargs, init.args.kw_defaults)}
        )
        launchers = {
            key for key, value in defaults.items() if self.qualified(dotted(value)) in PYTHON_LAUNCHERS
        }
        return {
            key for key, value in assignments(local_nodes(init)).items() if dotted(value) in launchers
        }

    def record_transport(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        key: str,
        injected: set[str],
        *,
        method: bool = False,
    ) -> None:
        nodes = list(local_nodes(function))
        params = [arg.arg for arg in (*function.args.posonlyargs, *function.args.args)]
        if method:
            params = params[1:]
        properties = []
        for call in nodes:
            if not isinstance(call, ast.Call):
                continue
            launcher = dotted(call.func)
            if self.qualified(launcher) not in PYTHON_LAUNCHERS and launcher not in injected:
                continue
            command = (
                call.args[0]
                if call.args
                else next((kw.value for kw in call.keywords if kw.arg == "args"), None)
            )
            names = {dotted(command)}
            for node in nodes:
                for target, value in assignments((node,)).items():
                    if target in names or dotted(value) in names:
                        names.add(target)
                        names.add(dotted(value))
            for index, param in enumerate(params):
                if param in names:
                    has_timeout = any(
                        kw.arg == "timeout"
                        and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                        for kw in call.keywords
                    )
                    properties.append((index, has_timeout))
        if properties:
            self.transports[key] = tuple(properties)
