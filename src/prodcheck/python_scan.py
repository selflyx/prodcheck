"""Python AST checks. Bindings and provenance are local, with lexical parent lookup."""

import ast
import io
import re
import tokenize
from dataclasses import dataclass, field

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
from .cli_patterns import PYTHON_EXEC_LAUNCHERS, PYTHON_LAUNCHERS
from .models import has_secret
from .python_cli import (
    Arguments,
    CommandFrame,
    CommandSummaries,
    Fuel,
    Resolve,
    Value,
    import_names,
    provider,
)
from .python_options import Options, mapping, options_for
from .python_options import key as option_key
from .sdk_patterns import METHODS, is_method_candidate, py_provider, valid_client
from .secret_context import TRANSLATION_CALLS, is_hint_field
from .source_text import newline_at, source_lines

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
SCOPE = (*FUNCTIONS, ast.Lambda, ast.ClassDef)
TRY = (ast.Try, ast.TryStar)
CLIENT = re.compile(
    r"^(?:openai\.(?:OpenAI|AsyncOpenAI|AzureOpenAI|AsyncAzureOpenAI)|"
    r"anthropic\.(?:Anthropic|AsyncAnthropic))$"
)
MODEL_METHOD = re.compile(
    r"(?:^|\.)(?:responses\.(?:create|stream|parse)|(?:chat\.)?completions\.create|"
    r"(?:beta\.)?chat\.completions\.parse|messages\.(?:create|stream|parse)|"
    r"(?:a?completion|generate_content(?:_async|_stream)?|"
    r"a?invoke|a?stream|a?predict|a?generate))$"
)
HTTP = {"get", "post", "put", "patch", "delete", "route", "api_route"}
VALIDATE = re.compile(
    r"(?:^|\.)(?:model_validate(?:_json)?|parse_obj|safe_parse|validate_tool_args|"
    r"validate_arguments|validate_args|validate_response|validate)(?:$|\.)"
)
RETRIEVAL_METHODS = {
    "retrieve", "similarity_search", "as_retriever", "vector_search", "get_relevant_documents",
}
TOOL_OPTIONS = {"tools", "toolsets", "tool_choice", "functions"}
TOOL_CALLS = {"dispatch_tool", "call_tool", "execute_tool", "run_tool", "invoke_tool"}
PRIVILEGED_OPTIONS = {
    "system",
    "system_prompt",
    "system_instruction",
    "developer_prompt",
    "instructions",
}
TOOL_RECEIVER = re.compile(
    r"(?:^|\.)(?:tool|selected_tool|function_tool|tools|tool_registry|tool_handlers)$"
)
FRAMEWORKS = {
    "pydantic_ai": ({"Agent"}, {"run", "run_sync", "run_stream", "iter"}),
    "crewai": ({"Crew"}, {"kickoff", "kickoff_async", "kickoff_for_each", "kickoff_for_each_async"}),
    "smolagents": ({"Agent", "CodeAgent", "MultiStepAgent", "ToolCallingAgent"}, {"run"}),
    "llama_index": (
        {
            "AgentRunner",
            "ReActAgent",
            "OpenAIAgent",
            "FunctionAgent",
            "AgentWorkflow",
            "FunctionCallingAgent",
        },
        {"run", "arun", "chat", "achat", "stream_chat", "astream_chat"},
    ),
    "langgraph": (
        {"StateGraph", "create_react_agent"},
        {"invoke", "ainvoke", "stream", "astream", "batch", "abatch"},
    ),
}
SQL_CALLS = {"execute", "executemany", "query", "executescript"}
STREAM_METHODS = {"stream", "astream", "generate_content_stream"}

CLI_FLAG_LITERAL = re.compile(r"""['"](?:-p|--print|exec|run)['"]""")
CLI_CONTEXT = re.compile(
    r"\b(?:subprocess|create_subprocess_exec|create_subprocess_shell|claude|codex|ollama)\b"
)

FIX_TOKENS = {
    "responses.create": "max_output_tokens",
    "chat.completions.create": "max_completion_tokens",
    "messages.create": "max_tokens",
}


def name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{name(node.value)}.{node.attr}".strip(".")
    return ""


def tail(value: str) -> str:
    return value.rsplit(".", 1)[-1]


def walk_local(node: ast.AST):
    """Traverse a subtree while leaving nested definitions to their own scope."""
    yield node
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, SCOPE):
            yield from walk_local(child)


def tracks_read(node: ast.AST, readers: set[str]) -> bool:
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return False
    return node.func.attr in {"read", "readline", "readexactly"} and name(node.func.value) in readers


@dataclass
class Context:
    node: ast.AST
    parent: "Context | None" = None
    bindings: dict[str, ast.AST | None] = field(default_factory=dict)
    imports: dict[str, str] = field(default_factory=dict)
    command_values: dict[str, Value] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)
    sdk_instances: dict[str, tuple[str, ast.Call | None]] = field(default_factory=dict)

    def sdk_instance(self, name: str) -> tuple[str, ast.Call | None]:
        if name in self.sdk_instances or name in self.bindings:
            return self.sdk_instances.get(name, ("", None))
        return self.parent.sdk_instance(name) if self.parent else ("", None)

    option_bags: dict[str, Options] = field(default_factory=dict)
    llm_functions: set[str] = field(default_factory=set)

    def annotation(self, key: str) -> str:
        if key in self.annotations or key in self.bindings:
            return self.annotations.get(key, "")
        return self.parent.annotation(key) if self.parent else ""

    def option_bag(self, name: str) -> Options | None:
        if name in self.option_bags or name in self.bindings:
            return self.option_bags.get(name)
        return self.parent.option_bag(name) if self.parent else None

    def command(self, name: str) -> Value:
        if name in self.command_values:
            return self.command_values[name]
        return self.parent.command(name) if self.parent else None

    def bound(self, key: str) -> ast.AST | None:
        if key in self.bindings:
            return self.bindings[key]
        return self.parent.bound(key) if self.parent else None

    def qualified(self, key: str) -> str:
        root, dot, rest = key.partition(".")
        if root in self.imports:
            return self.imports[root] + dot + rest
        if root in self.bindings or not self.parent:
            return key
        return self.parent.qualified(key)


def call_options(call: ast.Call | None) -> dict[str, ast.AST]:
    if call is None:
        return {}
    options = {kw.arg: kw.value for kw in call.keywords if kw.arg}
    for key in {
        "config",
        "generation_config",
        "model_kwargs",
        "http_options",
        "options",
    } & options.keys():
        value = options[key]
        if isinstance(value, ast.Call):
            options.update(call_options(value))
        if isinstance(value, ast.Dict):
            options.update(
                {
                    k.value: v
                    for k, v in zip(value.keys, value.values)
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                }
            )
    return options


def configured(options: dict[str, ast.AST], keys: set[str]) -> bool:
    for key, value in options.items():
        if key not in keys:
            continue
        if not isinstance(value, ast.Constant):
            return True
        if value.value is None or value.value is False or value.value == "":
            continue
        if value.value == 0 and key not in RETRY:
            continue
        return True
    return False


class PythonScanner(ast.NodeVisitor):
    def __init__(
        self, source: str, tree: ast.Module, imported_builder: Resolve, package: str, check_secrets: bool
    ):
        self.source = source
        self.check_secrets = check_secrets
        self.lines = source_lines(source)
        self.line_offsets = [0]
        for line in self.lines:
            self.line_offsets.append(self.line_offsets[-1] + len(line))
        self.result = Analysis()
        self.ctx = Context(tree)
        self.parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        self.scope_calls: dict[ast.AST, list[ast.Call]] = {}
        self.model_nodes: set[ast.Call] = set()
        self.llm_graphs: set[ast.Call] = set()
        self.classes = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}
        self.client_factories: dict[tuple[str, str], tuple[str, ast.Call | None]] = {}
        self.values: dict[ast.AST, frozenset[str]] = {}
        self.package = package
        self.commands = (
            CommandSummaries(tree, package, transports=bool(CLI_FLAG_LITERAL.search(source)))
            if CLI_CONTEXT.search(source)
            else None
        )
        self.imported_builder = imported_builder

    def visit_Import(self, node: ast.Import | ast.ImportFrom) -> None:
        self.ctx.imports.update(import_names(node, self.package))

    visit_ImportFrom = visit_Import

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)
        previous = self.ctx
        self.ctx = Context(node, previous)
        args = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
        self.ctx.bindings.update({arg.arg: None for arg in args})
        self.ctx.command_values.update({arg.arg: None for arg in args})
        self.ctx.annotations.update(
            {arg.arg: self.annotation_name(arg.annotation) for arg in args if arg.annotation is not None}
        )
        for child in node.body:
            self.visit(child)
        self.ctx = previous
        if node in self.scope_calls:
            previous.llm_functions.add(node.name)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        previous = self.ctx
        self.ctx = Context(node, previous)
        self.generic_visit(node)
        self.ctx = previous

    def visit_Lambda(self, node: ast.Lambda) -> None:
        previous = self.ctx
        self.ctx = Context(node, previous)
        self.ctx.bindings.update(
            {arg.arg: None for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)}
        )
        self.ctx.command_values.update(dict.fromkeys(self.ctx.bindings))
        self.visit(node.body)
        self.ctx = previous

    def store_command(self, targets: list[ast.expr], value: ast.expr | None) -> None:
        if self.commands is None:
            return
        frame = self.command_frame()
        resolved = frame.value(value)
        for target in targets:
            key = name(target)
            ctx = self.ctx
            if key.startswith("self.") and getattr(self.ctx.node, "name", "") == "__init__":
                ctx = self.local_class() or ctx
            frame.assign(target, resolved, ctx.command_values)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.generic_visit(node)
        if self.commands is not None:
            self.command_frame().augment(node, self.ctx.command_values)

    def known_mapping(self, node: ast.AST) -> Options | None:
        return self.ctx.option_bag(name(node))

    def store_options(self, target: ast.AST, value: ast.AST | None) -> None:
        if isinstance(target, ast.Name):
            bag = self.known_mapping(value) if value is not None else None
            if isinstance(value, ast.Dict):
                bag = mapping(value, self.known_mapping)
            if bag is None:
                self.ctx.option_bags.pop(target.id, None)
            else:
                self.ctx.option_bags[target.id] = bag
        elif isinstance(target, ast.Subscript) and name(target.value) and value is not None:
            field = option_key(target.slice)
            if field is not None:
                bag = self.known_mapping(target.value) or Options(opaque=True)
                self.ctx.option_bags[name(target.value)] = bag
                bag.fields[field] = value

    def update_options(self, node: ast.Call) -> None:
        if not isinstance(node.func, ast.Attribute):
            return
        method = node.func.attr
        target = name(node.func.value)
        if not target or method not in {"update", "setdefault", "pop", "clear"}:
            return
        bag = self.known_mapping(node.func.value)
        if bag is None:
            if self.ctx.bound(target) is None:
                return
            bag = Options(opaque=True)
            self.ctx.option_bags[target] = bag
        if method == "clear":
            bag.fields.clear()
            bag.opaque = False
        elif method in {"setdefault", "pop"} and node.args:
            field = option_key(node.args[0])
            if field is not None:
                if method == "pop":
                    bag.fields.pop(field, None)
                elif len(node.args) > 1:
                    bag.fields.setdefault(field, node.args[1])
        elif method == "update":
            if node.args:
                bag.merge(mapping(node.args[0], self.known_mapping))
            bag.merge(options_for(node, self.known_mapping, self.ctx.bound))

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        self.values[node.value] = self.provenance(node.value)
        self.store_command(node.targets, node.value)
        for target in node.targets:
            self.store_options(target, node.value)
            if isinstance(target, ast.Attribute) and name(target).startswith("self."):
                if (owner := self.local_class()) and getattr(self.ctx.node, "name", "") == "__init__":
                    instance = self.instance(node.value)
                    if instance[0]:
                        owner.sdk_instances[name(target)] = instance
                    owner.bindings[name(target)] = node.value
            if isinstance(target, ast.Name):
                self.ctx.bindings[target.id] = node.value

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        self.store_options(node.target, node.value)
        if node.value is not None:
            self.store_command([node.target], node.value)
            self.values[node.value] = self.provenance(node.value)
        if isinstance(node.target, ast.Attribute) and name(node.target).startswith("self."):
            if (owner := self.local_class()) and getattr(self.ctx.node, "name", "") == "__init__":
                if node.value is not None:
                    instance = self.instance(node.value)
                    if instance[0]:
                        owner.sdk_instances[name(node.target)] = instance
                owner.bindings[name(node.target)] = node.value
        if isinstance(node.target, ast.Name):
            self.ctx.bindings[node.target.id] = node.value
            self.ctx.annotations[node.target.id] = self.annotation_name(node.annotation)

    def check_message_roles(self, expression: ast.AST | None, depth: int = 0) -> None:
        if depth >= 7:
            return
        if isinstance(expression, ast.Name):
            self.check_message_roles(self.ctx.bound(expression.id), depth + 1)
        elif isinstance(expression, ast.Starred):
            self.check_message_roles(expression.value, depth + 1)
        elif isinstance(expression, (ast.List, ast.Tuple)):
            for item in expression.elts:
                self.check_message_roles(item, depth + 1)
        elif isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
            self.check_message_roles(expression.left, depth + 1)
            self.check_message_roles(expression.right, depth + 1)
        elif isinstance(expression, ast.Dict):
            fields = mapping(expression, self.known_mapping).fields
            role = fields.get("role")
            if isinstance(role, ast.Constant) and role.value in ("system", "developer"):
                if "user" in self.provenance(fields.get("content") or fields.get("text")):
                    self.result.add("PC006", expression.lineno)

    def secret_hint(self, node: ast.AST) -> bool:
        parent = self.parents.get(node)
        if isinstance(parent, ast.Expr):
            owner = self.parents.get(parent)
            if isinstance(owner, (ast.Module, ast.ClassDef, *FUNCTIONS)) and owner.body[0] is parent:
                return True
        current: ast.AST = node
        for _ in range(6):
            owner = self.parents.get(current)
            if isinstance(owner, ast.keyword) and owner.arg and is_hint_field(owner.arg):
                return True
            if isinstance(owner, ast.Dict):
                for key, value in zip(owner.keys, owner.values):
                    if (
                        value is current
                        and isinstance(key, ast.Constant)
                        and isinstance(key.value, str)
                        and is_hint_field(key.value)
                    ):
                        return True
            if isinstance(owner, ast.Call) and tail(name(owner.func)).lower() in TRANSLATION_CALLS:
                return True
            if owner is None or isinstance(owner, ast.stmt):
                break
            current = owner
        return False

    def hint_only_binding(self, node: ast.Constant) -> bool:
        parent = self.parents.get(node)
        if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
            target = parent.targets[0]
        elif isinstance(parent, ast.AnnAssign):
            target = parent.target
        else:
            return False
        if not isinstance(target, ast.Name) or not isinstance(self.ctx.node, FUNCTIONS):
            return False
        references = [
            value
            for value in ast.walk(self.ctx.node)
            if isinstance(value, ast.Name) and value.id == target.id and value is not target
        ]
        return bool(references) and all(
            isinstance(value.ctx, ast.Load) and self.secret_hint(value) for value in references
        )

    def visit_Constant(self, node: ast.Constant) -> None:
        if (
            self.check_secrets
            and isinstance(node.value, str)
            and has_secret(node.value)
            and not (self.secret_hint(node) or self.hint_only_binding(node))
        ):
            self.result.add("PC008", node.lineno)

    def parents_of(self, node: ast.AST):
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, SCOPE):
                return
            yield node

    def handled(self, node: ast.AST, stream: bool = False) -> bool:
        child = node
        for parent in self.parents_of(node):
            if isinstance(parent, TRY) and child in parent.body:
                for handler in parent.handlers:
                    if handler.type is None:
                        return True
                    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
                    expected = {"Exception", "BaseException"}
                    expected |= (
                        {
                            "APIError",
                            "APIConnectionError",
                            "TimeoutError",
                            "ReadError",
                            "HTTPError",
                            "ConnectionError",
                            "RuntimeError",
                        }
                        if stream
                        else {"JSONDecodeError", "ValueError", "ValidationError"}
                    )
                    if any(tail(name(error)) in expected for error in types):
                        return True
            child = parent
        return False

    def constructor(self, call: ast.Call) -> ast.Call | None:
        callee = call.func
        while isinstance(callee, ast.Attribute):
            if name(callee).startswith("self.") and (bound := self.ctx.bound(name(callee))):
                return bound if isinstance(bound, ast.Call) else None
            callee = callee.value
        if isinstance(callee, ast.Name):
            callee = self.ctx.bound(callee.id)
        return callee if isinstance(callee, ast.Call) else None

    @staticmethod
    def langchain_model(origin: str) -> bool:
        kind = tail(origin)
        # LangChain also exposes prompt formatters, graph runners and offline fake models.
        return kind == "init_chat_model" or (
            origin.startswith("langchain_")
            and ".fake" not in origin
            and bool(
                re.match(r"(?:Chat|AzureChat|OpenAI|Anthropic|HuggingFace|Ollama|Cohere|Bedrock)", kind)
            )
        )

    def annotation_name(self, node: ast.AST | None) -> str:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except SyntaxError:
                return ""
        while isinstance(node, ast.Subscript):
            node = node.value
        return self.ctx.qualified(name(node)) if node is not None else ""

    def factory_result(self, member: str) -> tuple[str, ast.Call | None]:
        context = self.local_class()
        if context is None:
            return "", None
        owner = context.node.name
        cache_key = owner, member
        if cache_key in self.client_factories:
            return self.client_factories[cache_key]
        stack = [owner]
        visited = set()
        result: tuple[str, ast.Call | None] = "", None
        while stack:
            label = stack.pop()
            if label in visited or label not in self.classes:
                continue
            visited.add(label)
            node = self.classes[label]
            method = next(
                (item for item in node.body if isinstance(item, FUNCTIONS) and item.name == member), None
            )
            if method is None:
                stack.extend(reversed([name(base) for base in node.bases]))
                continue
            aliases = {}
            for item in walk_local(method):
                if isinstance(item, (ast.Import, ast.ImportFrom)):
                    aliases.update(import_names(item, self.package))
                if not isinstance(item, ast.Return) or not isinstance(item.value, ast.Call):
                    continue
                prefix, dot, rest = name(item.value.func).partition(".")
                origin = aliases.get(prefix, self.ctx.qualified(prefix)) + dot + rest
                family, export = py_provider(origin)
                if valid_client(family, tail(export)):
                    result = origin, item.value
            break
        self.client_factories[cache_key] = result
        return result

    def sdk_alias(self, node: ast.AST, depth: int = 0) -> str:
        identifier = name(node)
        if not identifier or depth >= 8:
            return ""
        root, dot, suffix = identifier.partition(".")
        bound = self.ctx.bound(root)
        if isinstance(bound, (ast.Name, ast.Attribute)) and (origin := self.sdk_alias(bound, depth + 1)):
            return origin + dot + suffix
        return self.ctx.qualified(identifier)

    def instance(self, node: ast.AST, depth: int = 0) -> tuple[str, ast.Call | None]:
        if depth >= 8:
            return "", None
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"compile", "add_node"}:
                return self.instance(node.func.value, depth + 1)
            origin = self.sdk_alias(node.func) or self.annotation_name(node.func)
            if origin.startswith("self.") and (returned := self.factory_result(tail(origin)))[0]:
                return returned
            if isinstance(node.func, ast.Attribute) and node.func.attr == "get_generative_model":
                return self.instance(node.func.value, depth + 1)
            head, _, method = origin.rpartition(".")
            if method in {"from_tools", "from_tools_or_functions", "from_defaults"}:
                origin = head
            return origin, node
        identifier = name(node)
        if identifier and (saved := self.ctx.sdk_instance(identifier))[0]:
            return saved
        if identifier and (bound := self.ctx.bound(identifier)) is not None:
            origin, constructor = self.instance(bound, depth + 1)
            if origin:
                return origin, constructor
        return self.ctx.annotation(identifier), None

    def framework_call(self, node: ast.Call, key: str) -> bool:
        if key in {
            "agents.Runner.run",
            "agents.Runner.run_sync",
            "agents.Runner.run_streamed",
            "agents.run.Runner.run",
            "agents.run.Runner.run_sync",
            "agents.run.Runner.run_streamed",
        }:
            return bool(node.args or call_options(node).get("starting_agent"))
        if not isinstance(node.func, ast.Attribute):
            return False
        method = node.func.attr
        if not any(method in methods for _, methods in FRAMEWORKS.values()):
            return False
        origin, constructor = self.instance(node.func.value)
        root = origin.split(".", 1)[0]
        if root not in FRAMEWORKS:
            return False
        classes, methods = FRAMEWORKS[root]
        if tail(origin) not in classes or method not in methods:
            return False
        if tail(origin) == "StateGraph":
            return constructor in self.llm_graphs
        if root in {"langgraph", "pydantic_ai"} and constructor:
            model = call_options(constructor).get("model") or (
                constructor.args[0] if constructor.args else None
            )
            if model is not None:
                label = (
                    self.instance(model)[0] if not isinstance(model, ast.Constant) else str(model.value)
                )
                if re.search(r"fake|TestModel|FunctionModel", label, re.I):
                    return False
        return True

    def register_graph_node(self, node: ast.Call) -> None:
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "add_node" or not node.args:
            return
        origin, graph = self.instance(node.func.value)
        if not origin.startswith("langgraph.") or tail(origin) != "StateGraph" or graph is None:
            return
        handler = node.args[1] if len(node.args) > 1 else call_options(node).get("action", node.args[0])
        context = self.ctx
        while context is not None:
            if name(handler) in context.llm_functions:
                self.llm_graphs.add(graph)
                return
            context = context.parent
        if handler in self.scope_calls or self.langchain_model(self.instance(handler)[0]):
            self.llm_graphs.add(graph)

    def check_instruction_args(self, node: ast.Call, options: dict[str, ast.AST] | None = None) -> None:
        fields = {kw.arg: kw.value for kw in node.keywords if kw.arg} if options is None else options
        if any(
            field in PRIVILEGED_OPTIONS and "user" in self.provenance(value)
            for field, value in fields.items()
        ):
            self.result.add("PC006", node.lineno)

    def check_instruction_template(self, node: ast.Call, key: str) -> None:
        if key.startswith("langchain") and (
            key.endswith((".SystemMessage", ".SystemMessagePromptTemplate.from_template"))
        ):
            values = [
                *node.args[:1],
                *(kw.value for kw in node.keywords if kw.arg in {"content", "template"}),
            ]
            if any("user" in self.provenance(value) for value in values):
                self.result.add("PC006", node.lineno)
        if (
            key.startswith("langchain")
            and key.endswith(".ChatPromptTemplate.from_messages")
            and node.args
        ):
            messages = node.args[0]
            if isinstance(messages, ast.Name):
                messages = self.ctx.bound(messages.id)
            if isinstance(messages, (ast.List, ast.Tuple)):
                for entry in messages.elts:
                    if isinstance(entry, (ast.List, ast.Tuple)) and len(entry.elts) >= 2:
                        role, text = entry.elts[:2]
                        if (
                            isinstance(role, ast.Constant)
                            and role.value in ("system", "developer")
                            and "user" in self.provenance(text)
                        ):
                            self.result.add("PC006", entry.lineno)
        root = key.split(".", 1)[0]
        if root in FRAMEWORKS and tail(key) in FRAMEWORKS[root][0] or key == "agents.Agent":
            self.check_instruction_args(node)

    def model_call(self, call: ast.Call) -> tuple[str, ast.Call | None]:
        qualified = self.sdk_alias(call.func)
        family, direct = py_provider(qualified)
        if direct in METHODS.get(family, ()):
            return qualified, None
        if not is_method_candidate(qualified):
            return "", None
        receiver = call.func
        suffix: list[str] = []
        while isinstance(receiver, ast.Attribute):
            suffix.insert(0, receiver.attr)
            receiver = receiver.value
            origin, constructor = self.instance(receiver)
            family, export = py_provider(origin)
            if valid_client(family, tail(export)) and ".".join(suffix) in METHODS.get(family, ()):
                return origin, constructor
        if not MODEL_METHOD.search(qualified):
            return "", None
        constructor = self.constructor(call)
        origin = self.ctx.qualified(name(constructor.func)) if constructor else ""
        if origin.startswith("langchain") and not self.langchain_model(origin):
            if tail(origin) != "create_agent":
                return "", None
            model = call_options(constructor).get("model")
            if model is None and constructor.args:
                model = constructor.args[0]
            if isinstance(model, ast.Name):
                model = self.ctx.bound(model.id)
            if isinstance(model, ast.Call) and self.langchain_model(
                self.ctx.qualified(name(model.func))
            ):
                return origin, model
            if (
                isinstance(model, ast.Constant)
                and isinstance(model.value, str)
                and re.match(
                    r"^(?:(?:openai|anthropic|google_genai|azure_openai):|gpt-|claude-|gemini-)",
                    model.value,
                )
            ):
                return origin, constructor
            return "", None
        if origin.startswith("langchain") and self.langchain_model(origin):
            return origin, constructor
        return "", None

    def provenance(self, node: ast.AST | None) -> frozenset[str]:
        if node is None:
            return frozenset()
        if node in self.values:
            return self.values[node]
        if isinstance(node, ast.Name):
            bound = self.ctx.bound(node.id)
            if bound in self.values:
                return self.values[bound]
            origins = set()
            if USER_NAME.fullmatch(node.id):
                origins.add("user")
            if RETRIEVAL.fullmatch(node.id):
                origins.add("retrieval")
            return frozenset(origins)
        if isinstance(node, ast.Call):
            key = self.ctx.qualified(name(node.func))
            if VALIDATE.search(key):
                return frozenset()
            if node in self.model_nodes:
                return frozenset({"model"})
            if tail(key) in RETRIEVAL_METHODS:
                return frozenset({"retrieval"})
            if isinstance(node.func, ast.Attribute):
                receiver = self.provenance(node.func.value)
            else:
                receiver = frozenset()
            return receiver.union(
                *(self.provenance(arg) for arg in (*node.args, *(kw.value for kw in node.keywords)))
            )
        if isinstance(node, ast.Attribute):
            origins = set(self.provenance(node.value))
            if node.attr in {"tool_calls", "function_call", "tool_calls_delta"} and "model" in origins:
                origins.add("tool")
            return frozenset(origins)
        if isinstance(node, ast.Subscript):
            origins = self.provenance(node.value)
            if isinstance(node.slice, ast.Slice) and node.slice.upper is not None:
                return origins - {"retrieval"}
            if (
                "model" in origins
                and isinstance(node.slice, ast.Constant)
                and node.slice.value
                in (
                    "tool_calls",
                    "function_call",
                )
            ):
                return origins | {"tool"}
            return origins
        return frozenset().union(*(self.provenance(child) for child in ast.iter_child_nodes(node)))

    def insertion(self, node: ast.Call, value: str) -> tuple[int, str] | None:
        if node.args or any(kw.arg is None for kw in node.keywords):
            return None
        if node.keywords:
            first = node.keywords[0]
            line, col = first.lineno, first.col_offset
        else:
            line, col = node.end_lineno, node.end_col_offset - 1
        # AST columns count UTF-8 bytes, not characters.
        column = len(self.lines[line - 1].encode()[:col].decode())
        offset = self.line_offsets[line - 1] + column
        if node.keywords:
            indent = self.lines[line - 1][:column]
            if not indent.strip() and line > node.lineno:
                newline = newline_at(self.source, offset)
                value += "," + newline + indent
            else:
                value += ", "
        return offset, value

    def local_class(self) -> Context | None:
        context = self.ctx
        while context is not None and not isinstance(context.node, ast.ClassDef):
            context = context.parent
        return context

    def command_key(self, key: str) -> str:
        if key.startswith("self.") and (owner := self.local_class()):
            return owner.node.name + key[4:]
        return key

    def resolve_command(self, key: str, args: Arguments, depth: int, fuel: Fuel) -> Value:
        if self.commands and key in self.commands.functions:
            return self.commands.resolve(key, args, depth, fuel, self.imported_builder)
        return self.imported_builder(key, args, depth, fuel)

    def command_frame(self) -> CommandFrame:
        return CommandFrame(
            self.ctx.command, lambda key: self.ctx.qualified(self.command_key(key)), self.resolve_command
        )

    def cli_call(self, node: ast.Call, key: str) -> tuple[str, bool]:
        if self.commands is None:
            return "", False
        if key in PYTHON_LAUNCHERS:
            frame = self.command_frame()
            options = call_options(node)
            if key in PYTHON_EXEC_LAUNCHERS:
                command = frame.expand(node.args)
            else:
                command = frame.value(node.args[0] if node.args else options.get("args"))
            return provider(command), configured(options, TIMEOUT)
        local = self.command_key(name(node.func))
        for index, bounded in self.commands.transports.get(local, ()):
            if index < len(node.args):
                if detected := provider(self.command_frame().value(node.args[index])):
                    return detected, bounded
        return "", False

    def waits_with_timeout(self, launch: ast.Call) -> bool:
        """Recognize wait_for(proc.communicate(), timeout) on this subprocess result."""
        assigned = self.parents.get(launch)
        if isinstance(assigned, ast.Await):
            assigned = self.parents.get(assigned)
        if not isinstance(assigned, ast.Assign):
            return False
        names = {name(target) for target in assigned.targets}
        for candidate in walk_local(self.ctx.node):
            if (
                not isinstance(candidate, ast.Call)
                or candidate.lineno < launch.lineno
                or self.ctx.qualified(name(candidate.func)) != "asyncio.wait_for"
            ):
                continue
            if not candidate.args or not isinstance(candidate.args[0], ast.Call):
                continue
            first = name(candidate.args[0].func)
            options = call_options(candidate)
            receiver, _, method = first.rpartition(".")
            if (
                receiver in names
                and method in {"wait", "communicate"}
                and (
                    configured(options, TIMEOUT)
                    or len(candidate.args) > 1
                    and configured({"timeout": candidate.args[1]}, TIMEOUT)
                )
            ):
                return True
        return self.stream_idle_timeout(launch, names)

    def stream_idle_timeout(self, launch: ast.Call, process_names: set[str]) -> bool:
        """Recognize a subprocess stdout read guarded by a timeout in its enclosing runner."""
        readers = {f"{process}.stdout" for process in process_names}
        nodes = sorted(
            (item for item in ast.walk(self.ctx.node) if getattr(item, "lineno", 0) >= launch.lineno),
            key=lambda item: item.lineno,
        )
        read_tasks: set[str] = set()
        for item in nodes:
            if isinstance(item, (ast.Assign, ast.AnnAssign)) and item.value is not None:
                targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                if name(item.value) in readers:
                    readers.update(name(target) for target in targets if name(target))
                if (
                    isinstance(item.value, ast.Call)
                    and self.ctx.qualified(name(item.value.func)) == "asyncio.create_task"
                ):
                    if item.value.args and tracks_read(item.value.args[0], readers):
                        read_tasks.update(name(target) for target in targets if name(target))
            if not isinstance(item, ast.Call) or not item.args:
                continue
            method = self.ctx.qualified(name(item.func))
            if method == "asyncio.wait_for" and tracks_read(item.args[0], readers):
                if configured(call_options(item), TIMEOUT) or (
                    len(item.args) > 1 and configured({"timeout": item.args[1]}, TIMEOUT)
                ):
                    return True
            if (
                method == "asyncio.wait"
                and isinstance(item.args[0], (ast.Set, ast.List, ast.Tuple))
                and any(name(task) in read_tasks for task in item.args[0].elts)
                and configured(call_options(item), TIMEOUT)
            ):
                return True
        return False

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        key = self.ctx.qualified(name(node.func))
        if (
            self.commands
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"append", "extend", "insert", "clear", "pop", "remove"}
        ):
            self.command_frame().mutate(node)
        self.update_options(node)
        self.check_instruction_template(node, key)
        self.register_graph_node(node)
        if tail(key) in RETRIEVAL_METHODS:
            self.result.breakpoint_stages.add("retrieval")
        origin, constructor = self.model_call(node)
        delegated = self.framework_call(node, key)
        provider, bounded = self.cli_call(node, key)
        if origin or provider or delegated:
            self.model_nodes.add(node)
            self.result.model_lines.append(node.lineno)
            self.scope_calls.setdefault(self.ctx.node, []).append(node)
            model_constructor = constructor
            if delegated:
                self.result.breakpoint_stages.add("agent-loop")
                if isinstance(node.func, ast.Attribute):
                    _, model_constructor = self.instance(node.func.value)
            if not provider and (
                TOOL_OPTIONS & call_options(node).keys()
                or model_constructor and TOOL_OPTIONS & call_options(model_constructor).keys()
            ):
                self.result.breakpoint_stages.add("tools")
            if provider:
                self.result.transports[node.lineno] = "cli"
                if not (bounded or self.enclosing_timeout(node) or self.waits_with_timeout(node)):
                    self.result.add("PC001", node.lineno)
            elif delegated:
                self.result.transports[node.lineno] = "framework"
                self.check_instruction_args(node)
                if node.args:
                    self.check_message_roles(node.args[0])
                for kw in node.keywords:
                    if kw.arg in {"messages", "input", "contents", "message_history"}:
                        self.check_message_roles(kw.value)
            else:
                self.check_model(node, origin, constructor)
        checks_json = key in {"json.loads", "orjson.loads", "ujson.loads"}
        checks_sink = self.is_sink(key) and not provider
        checks_tool = (
            tail(key) in TOOL_CALLS
            or isinstance(node.func, ast.Subscript)
            and bool(TOOL_RECEIVER.search(name(node.func.value)))
            or isinstance(node.func, ast.Attribute)
            and node.func.attr in {"invoke", "run"}
            and bool(TOOL_RECEIVER.search(name(node.func.value)))
        )
        if not (checks_json or checks_sink or checks_tool):
            return
        provenance = [self.provenance(arg) for arg in node.args]
        if checks_json and provenance and "model" in provenance[0]:
            self.result.considered.add("PC004")
            parent = self.parents.get(node)
            validated = isinstance(parent, ast.Call) and VALIDATE.search(name(parent.func))
            if not (self.handled(node) or validated):
                self.result.add("PC004", node.lineno)
        if checks_sink:
            sink_input = provenance[0] if provenance else frozenset()
            sink_input = sink_input.union(
                *(
                    self.provenance(kw.value)
                    for kw in node.keywords
                    if kw.arg in {"args", "cmd", "command", "sql", "query", "source"}
                )
            )
            if "model" in sink_input:
                self.result.add("PC007", node.lineno)
        if checks_tool:
            if any(
                "tool" in flag
                for flag in (*provenance, *(self.provenance(kw.value) for kw in node.keywords))
            ):
                self.result.breakpoint_stages.add("tools")
                self.result.add("PC005", node.lineno)

    def visit_For(self, node: ast.For | ast.AsyncFor) -> None:
        self.visit(node.iter)
        self.values[node.iter] = self.provenance(node.iter)
        if isinstance(node.target, ast.Attribute) and name(node.target).startswith("self."):
            if (owner := self.local_class()) and getattr(self.ctx.node, "name", "") == "__init__":
                owner.bindings[name(node.target)] = node.iter
        if self.commands is not None:
            self.command_frame().assign(node.target, None, self.ctx.command_values)
        if isinstance(node.target, ast.Name):
            self.ctx.bindings[node.target.id] = node.iter
        for child in (*node.body, *node.orelse):
            self.visit(child)

    visit_AsyncFor = visit_For

    @staticmethod
    def is_sink(key: str) -> bool:
        # Adapted from PyCQA/bandit (Apache-2.0), bandit/plugins/exec.py
        if key in {"exec", "builtins.exec"}:
            return True
        return (
            key
            in {
                "eval",
                "builtins.eval",
                "os.system",
                "os.popen",
                "asyncio.create_subprocess_shell",
                "asyncio.create_subprocess_exec",
            }
            or key.startswith("subprocess.")
            or tail(key) in SQL_CALLS
        )

    def enclosing_timeout(self, node: ast.Call) -> bool:
        for parent in self.parents_of(node):
            if (
                isinstance(parent, ast.Call)
                and self.ctx.qualified(name(parent.func)) == "asyncio.wait_for"
            ):
                if configured(call_options(parent), TIMEOUT):
                    return True
                if len(parent.args) > 1 and configured({"timeout": parent.args[1]}, TIMEOUT):
                    return True
            if isinstance(parent, (ast.With, ast.AsyncWith)):
                if any(
                    isinstance(item.context_expr, ast.Call)
                    and self.ctx.qualified(name(item.context_expr.func))
                    in {"asyncio.timeout", "asyncio.timeout_at"}
                    for item in parent.items
                ):
                    return True
        return False

    def check_model(self, node: ast.Call, origin: str, constructor: ast.Call | None) -> None:
        call_config = options_for(node, self.known_mapping, self.ctx.bound)
        client_config = options_for(constructor, self.known_mapping, self.ctx.bound)
        local = call_config.fields
        options = {**client_config.fields, **local}
        opaque = call_config.opaque or client_config.opaque
        key = name(node.func)
        suffix = next((value for value in FIX_TOKENS if key.endswith("." + value)), "")
        supported = bool(CLIENT.fullmatch(origin) and suffix and constructor)
        direct = supported and (
            (origin.startswith("anthropic.") and suffix == "messages.create")
            or (origin.startswith("openai.") and suffix != "messages.create")
        )
        retry_scope = self.ctx.node
        decorators = getattr(retry_scope, "decorator_list", [])
        retry = any(
            re.search(
                r"(?:retry|backoff)",
                self.ctx.qualified(name(item.func if isinstance(item, ast.Call) else item)),
                re.I,
            )
            for item in decorators
        )
        retry |= any(
            isinstance(parent, TRY)
            and any(
                isinstance(expr, ast.Call)
                and re.search(r"(?:sleep|backoff|retry)", name(expr.func), re.I)
                for handler in parent.handlers
                for expr in walk_local(handler)
            )
            for parent in self.parents_of(node)
        )
        self.result.option(
            "PC001",
            node.lineno,
            not (opaque or configured(options, TIMEOUT) or self.enclosing_timeout(node)),
            self.insertion(node, "timeout=30.0") if direct and not TIMEOUT & options.keys() else None,
            verified=not opaque,
        )
        self.result.option(
            "PC002",
            node.lineno,
            not (opaque or configured(options, RETRY) or retry),
            self.insertion(constructor, "max_retries=2")
            if direct and not RETRY & options.keys()
            else None,
            verified=not opaque,
        )
        self.result.option(
            "PC003",
            node.lineno,
            not (opaque or configured(options, TOKENS)),
            self.insertion(node, f"{FIX_TOKENS[suffix]}=512")
            if direct
            and not TOKENS & options.keys()
            and (origin.startswith("openai.") or "max_tokens" not in local)
            else None,
            verified=not opaque,
        )
        self.check_instruction_args(node, local)
        if node.args:
            self.check_message_roles(node.args[0])
        for parameter in {"messages", "input", "contents"} & local.keys():
            self.check_message_roles(local[parameter])
        for kw in node.keywords:
            if kw.arg in {"prompt", "messages", "input", "contents", "system", "instructions"}:
                if "retrieval" in self.provenance(kw.value):
                    self.result.add("PC015", node.lineno)
        if node.args and "retrieval" in self.provenance(node.args[0]):
            self.result.add("PC015", node.lineno)
        model = next((value for field, value in options.items() if field in MODEL), None)
        if isinstance(model, ast.Name):
            model = self.ctx.bound(model.id) or model
        if model is None and constructor and constructor.args:
            model = constructor.args[0]
        moving = (
            isinstance(model, ast.Constant)
            and isinstance(model.value, str)
            and MOVING.search(model.value)
        )
        fallback = configured(options, FALLBACK) or any(
            isinstance(parent, TRY)
            and any(
                isinstance(call, ast.Call) and MODEL_METHOD.search(name(call.func))
                for handler in parent.handlers
                for call in walk_local(handler)
            )
            for parent in self.parents_of(node)
        )
        if moving or (not opaque and not fallback):
            self.result.add("PC014", node.lineno)
        streaming = tail(key) in STREAM_METHODS or (
            isinstance(local.get("stream"), ast.Constant) and local["stream"].value is True
        )
        if streaming:
            self.result.option("PC010", node.lineno, not self.handled(node, stream=True))

    def finish(self) -> Analysis:
        for scope, model_calls in self.scope_calls.items():
            direct_calls = [
                call for call in model_calls if self.result.transports.get(call.lineno) != "framework"
            ]
            if not direct_calls:
                continue
            model_calls = direct_calls
            calls = [name(node.func) for node in walk_local(scope) if isinstance(node, ast.Call)]
            self.result.option(
                "PC012", model_calls[0].lineno, not any(LOG.search(call) for call in calls)
            )
            decorators = getattr(scope, "decorator_list", ())
            decorator_names = [
                name(item.func if isinstance(item, ast.Call) else item) for item in decorators
            ]
            route = any("." in key and tail(key) in HTTP for key in decorator_names)
            if route:
                self.result.option(
                    "PC013",
                    model_calls[0].lineno,
                    not any(BUDGET.search(key) for key in (*calls, *decorator_names)),
                )
            for call in model_calls:
                for parent in self.parents_of(call):
                    if isinstance(parent, ast.While):
                        bounded = LOOP_BUDGET.search(ast.unparse(parent.test)) or any(
                            isinstance(child, ast.If)
                            and LOOP_BUDGET.search(ast.unparse(child.test))
                            and any(
                                isinstance(statement, (ast.Break, ast.Return))
                                for statement in child.body
                            )
                            for child in walk_local(parent)
                        )
                    elif isinstance(parent, (ast.For, ast.AsyncFor)):
                        iterator = name(parent.iter)
                        called = name(parent.iter.func) if isinstance(parent.iter, ast.Call) else ""
                        if isinstance(parent, ast.AsyncFor):
                            continue
                        # A synchronous batch is distinct from a loop that
                        # grows its own queue or uses an open-ended iterator.
                        bounded = tail(called) not in {"count", "cycle", "repeat"} and not any(
                            isinstance(child, ast.Call)
                            and isinstance(child.func, ast.Attribute)
                            and name(child.func.value) == iterator
                            and child.func.attr in {"append", "extend", "insert"}
                            for child in walk_local(parent)
                        )
                    else:
                        continue
                    if (
                        isinstance(parent, ast.While)
                        or not bounded
                        or isinstance(parent, ast.For) and LOOP_BUDGET.search(ast.unparse(parent.iter))
                    ):
                        self.result.breakpoint_stages.add("agent-loop")
                    if not bounded:
                        self.result.add("PC009", parent.lineno)
        return self.result


def analyze_python(
    source: str,
    imported_builder: Resolve = lambda *_: None,
    *,
    package: str = "",
    check_secrets: bool = True,
) -> Analysis:
    tree = ast.parse(source)
    scanner = PythonScanner(source, tree, imported_builder, package, check_secrets)
    scanner.visit(tree)
    result = scanner.finish()
    result.comments = [
        (token.start[0], token.string)
        for token in tokenize.generate_tokens(io.StringIO(source, newline=None).readline)
        if token.type == tokenize.COMMENT
    ]
    return result
