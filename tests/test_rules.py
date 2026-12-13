from textwrap import dedent

import pytest
from conftest import synthetic_credential

from prodcheck.js_scan import analyze_javascript
from prodcheck.python_scan import analyze_python

PY = "from openai import OpenAI\nclient = OpenAI()\n"
JS = 'import { generateText, streamText } from "ai";\n'
PY_CALL = 'client.responses.create(model="model-snapshot", input="Hello")'
JS_CALL = 'await generateText({model: "model-snapshot", prompt: "Hello"})'
PY_RESPONSE = PY + "result = " + PY_CALL + "\n"
JS_RESPONSE = JS + "const result = " + JS_CALL + ";\n"
SYNTHETIC_KEY = synthetic_credential()

PY_CASES = [
    ("PC001", PY + PY_CALL, PY + PY_CALL.replace("model=", "timeout=12.0, model=")),
    ("PC002", PY + PY_CALL, PY.replace("OpenAI()", "OpenAI(max_retries=0)") + PY_CALL),
    ("PC003", PY + PY_CALL, PY + PY_CALL.replace("model=", "max_output_tokens=40, model=")),
    (
        "PC004",
        PY_RESPONSE + "import json\nvalue = json.loads(result.output_text)",
        PY_RESPONSE
        + "import json\ntry:\n    value = json.loads(result.output_text)\nexcept ValueError:\n    value = {}",
    ),
    (
        "PC005",
        PY_RESPONSE + "args = result.tool_calls[0].arguments\ncall_tool(args)",
        PY_RESPONSE + "args = ToolArgs.model_validate(result.tool_calls[0].arguments)\ncall_tool(args)",
    ),
    (
        "PC006",
        PY + 'client.responses.create(instructions=f"Support: {user_input}")',
        PY + 'client.responses.create(instructions="Support", input=user_input)',
    ),
    (
        "PC007",
        PY_RESPONSE + "cursor.execute(result.output_text)",
        PY_RESPONSE + 'cursor.execute("SELECT name FROM items WHERE id = ?", (result.output_text,))',
    ),
    ("PC008", f'token = "{SYNTHETIC_KEY}"', 'token = os.environ["OPENAI_API_KEY"]'),
    ("PC009", PY + f"while active:\n    {PY_CALL}", PY + f"for step in range(10):\n    {PY_CALL}"),
    (
        "PC010",
        PY + "client.responses.stream(input='Hello')",
        PY + "try:\n    client.responses.stream(input='Hello')\nexcept APIError:\n    handle_error()",
    ),
    ("PC012", PY + PY_CALL, PY + PY_CALL + "\nlogger.info('model call complete')"),
    (
        "PC013",
        PY + f"@app.post('/answer')\nasync def answer():\n    {PY_CALL}",
        PY + f"@app.post('/answer')\nasync def answer():\n    enforce_rate_limit()\n    {PY_CALL}",
    ),
    (
        "PC014",
        PY + PY_CALL.replace("model-snapshot", "model-latest"),
        "import litellm\nlitellm.completion(model='model-snapshot', fallbacks=['model-2'])",
    ),
    (
        "PC015",
        PY + 'client.responses.create(input=f"Context: {documents}")',
        PY + 'client.responses.create(input=f"Context: {documents[:4]}")',
    ),
]

JS_CASES = [
    (
        "PC001",
        JS + JS_CALL,
        JS + JS_CALL.replace("model:", "abortSignal: AbortSignal.timeout(3000), model:"),
    ),
    ("PC002", JS + JS_CALL, JS + JS_CALL.replace("model:", "maxRetries: 0, model:")),
    ("PC003", JS + JS_CALL, JS + JS_CALL.replace("model:", "maxOutputTokens: 40, model:")),
    (
        "PC004",
        JS_RESPONSE + "const value = JSON.parse(result.text);",
        JS_RESPONSE + "try { const value = JSON.parse(result.text); } catch (err) { fail(err); }",
    ),
    (
        "PC005",
        JS_RESPONSE + "const args = result.toolCalls[0].args;\ncallTool(args);",
        JS_RESPONSE + "const args = ToolArgs.parse(result.toolCalls[0].args);\ncallTool(args);",
    ),
    (
        "PC006",
        JS + "await generateText({system: `Support: ${userInput}`});",
        JS + 'await generateText({system: "Support", prompt: userInput});',
    ),
    (
        "PC007",
        JS_RESPONSE + "db.query(result.text);",
        JS_RESPONSE + 'db.query("SELECT name FROM items WHERE id = $1", [result.text]);',
    ),
    ("PC008", f'const token = "{SYNTHETIC_KEY}";', "const token = process.env.OPENAI_API_KEY;"),
    (
        "PC009",
        JS + f"while (active) {{ {JS_CALL}; }}",
        JS + f"for (let step = 0; step < maxSteps; step++) {{ {JS_CALL}; }}",
    ),
    (
        "PC010",
        JS + 'await streamText({prompt: "Hello"});',
        JS + 'await streamText({prompt: "Hello", onError: handleError});',
    ),
    ("PC012", JS + JS_CALL, JS + JS_CALL + ";\nlogger.info('model call complete');"),
    (
        "PC013",
        JS + f"export async function POST(request) {{ {JS_CALL}; }}",
        JS + f"export async function POST(request) {{ await enforceRateLimit(request); {JS_CALL}; }}",
    ),
    (
        "PC014",
        JS + JS_CALL.replace("model-snapshot", "model-latest"),
        JS + JS_CALL.replace("model:", "fallbacks: [backupModel], model:"),
    ),
    (
        "PC015",
        JS + "await generateText({prompt: `Context: ${documents}`});",
        JS + "await generateText({prompt: `Context: ${documents.slice(0, 4)}`});",
    ),
]


@pytest.mark.parametrize("rule,bad,good", PY_CASES, ids=[case[0] for case in PY_CASES])
@pytest.mark.parametrize("positive", [True, False], ids=["detect", "mitigated"])
def test_python_rule(rule, bad, good, positive):
    result = analyze_python(bad if positive else good)
    assert (rule in {hit for hit, _ in result.hits}) is positive


@pytest.mark.parametrize("rule,bad,good", JS_CASES, ids=[case[0] for case in JS_CASES])
@pytest.mark.parametrize("positive", [True, False], ids=["detect", "mitigated"])
def test_js_rule(rule, bad, good, positive):
    result = analyze_javascript(bad if positive else good)
    assert (rule in {hit for hit, _ in result.hits}) is positive


@pytest.mark.parametrize(
    "source",
    [
        'import openai as oa\nc = oa.AsyncOpenAI()\nc.responses.create(input="hi")',
        'from anthropic import Anthropic as Client\nc = Client()\nc.messages.create(model="a")',
        'from google import genai\nc = genai.Client()\nc.models.generate_content(model="b")',
        'from google.generativeai import GenerativeModel\nc = GenerativeModel("b")\nc.generate_content("hi")',
        'from langchain_openai import ChatOpenAI\nc = ChatOpenAI()\nc.invoke("hi")',
        'from litellm import completion as complete\ncomplete(model="a", messages=[])',
    ],
)
def test_python_sdk_origins(source):
    found = analyze_python(source)
    assert len(found.model_lines) == 1
    assert ("PC001", found.model_lines[0]) in found.hits


@pytest.mark.parametrize(
    "source",
    [
        'import OpenAI from "openai"; const sdk = new OpenAI(); sdk.responses.create({ model: "a" });',
        'import Anthropic from "@anthropic-ai/sdk"; const sdk = new Anthropic(); sdk.messages.create({model:"a"});',
        'import { GoogleGenAI as GenAI } from "@google/genai"; const sdk = new GenAI(); sdk.models.generateContent({model:"a"});',
        'import { ChatOpenAI } from "@langchain/openai"; const sdk = new ChatOpenAI(); sdk.invoke("hi");',
        'import { generateText as gen } from "ai"; gen({model:"a"});',
        'import * as ai from "ai"; ai.generateText({model:"a"});',
    ],
)
def test_js_sdk_origins(source):
    found = analyze_javascript(source)
    assert len(found.model_lines) == 1
    assert ("PC001", found.model_lines[0]) in found.hits


@pytest.mark.parametrize(
    "example",
    [
        'print("client.responses.create()")',
        "from mylib import OpenAI\nclient = OpenAI()\nclient.responses.create()",
        "from datetime import date\njson.loads(date.today().isoformat())",
        'while active:\n    print("work")',
        f'# key = "{SYNTHETIC_KEY}"',
    ],
)
def test_python_benign_unrelated_code(example):
    assert not analyze_python(example).hits


@pytest.mark.parametrize(
    "example",
    [
        "const message = \"generateText({model: 'demo'})\";",
        'import { generateText } from "report-utils"; generateText({model:"table"});',
        "const value = JSON.parse(savedPreferences);",
        "while (active) { tick(); }",
        f'// key = "{SYNTHETIC_KEY}"',
    ],
)
def test_js_benign_unrelated_code(example):
    assert not analyze_javascript(example).hits


def test_python_logging_in_an_unrelated_function():
    source = PY + dedent(f"""\
        def run():
            {PY_CALL}
        def unrelated():
            logger.info("job")
    """)
    assert ("PC012", 4) in analyze_python(source).hits


def test_python_tenacity_decorator():
    source = PY + dedent(f"""\
        from tenacity import retry as try_again
        @try_again()
        def run():
            {PY_CALL}
    """)
    assert not any(rule == "PC002" for rule, _ in analyze_python(source).hits)


def test_python_wrong_exception_does_not_guard_json():
    source = (
        PY_RESPONSE + "import json\ntry:\n    json.loads(result.output_text)\nexcept KeyError:\n    pass"
    )
    assert ("PC004", 6) in analyze_python(source).hits


def test_python_ignores_key_as_sql_parameter():
    assert not any(
        rule == "PC007"
        for rule, _ in analyze_python(
            PY_RESPONSE + 'cursor.execute("SELECT name FROM items WHERE value=?", (result.output_text,))'
        ).hits
    )


def test_js_non_model_function_cannot_resolve_vercel_import():
    assert not analyze_javascript(
        'import { generateText as make } from "ai"; generateText({});'
    ).model_lines


def test_js_comments_do_not_stop_balanced_scanning():
    result = analyze_javascript(JS + 'generateText({/* } */ model: "demo", maxOutputTokens: 100});')
    assert ("PC001", 2) in result.hits
    assert ("PC003", 2) not in result.hits


def test_js_jsx_template_model_provenance():
    result = analyze_javascript(JS_RESPONSE + "const json = JSON.parse(`Answer: ${result.text}`);")
    assert ("PC004", 3) in result.hits


def test_js_route_not_confused_by_static_data():
    result = analyze_javascript(JS + f'export async function POST() {{ "rateLimit"; {JS_CALL}; }}')
    assert ("PC013", 2) in result.hits


def test_python_sink_keyword_args():
    code = PY_RESPONSE + "import subprocess\nsubprocess.run(args=[result.output_text])"
    assert ("PC007", 5) in analyze_python(code).hits


def test_python_known_openai_alias_with_fallback():
    source = "from litellm import completion\ncompletion(model='gpt-4o', fallbacks=['backup'])"
    assert ("PC014", 2) in analyze_python(source).hits


def test_js_known_openai_alias_with_fallback():
    source = JS + 'generateText({ model: openai("gpt-4o-mini"), fallbacks: [backup] });'
    assert ("PC014", 2) in analyze_javascript(source).hits


def test_js_dynamic_tool_dispatch_is_flagged():
    source = JS_RESPONSE + "tools[toolName](result.toolCalls[0].args);"
    assert ("PC005", 3) in analyze_javascript(source).hits


@pytest.mark.parametrize(
    "code",
    [
        'import subprocess as sp\nsp.run(["claude", "-p", "Hello"])',
        'from subprocess import run\nrun(args=["/tools/codex", "exec", "-"])',
        'from subprocess import check_output\ncheck_output("claude --print Hello", shell=True)',
        'import shutil, subprocess\nbinary = shutil.which("claude")\nargs = [binary, "-p"]\nsubprocess.run(args, timeout=5)',
        'import asyncio\nasync def f():\n    return await asyncio.create_subprocess_exec("codex", "exec", "-")',
        'import subprocess\nsubprocess.run([r"C:\\tools\\claude.exe", "--print", "Hello"])',
    ],
)
def test_python_recognizes_cli_generation(code):
    assert len(analyze_python(code).model_lines) == 1


@pytest.mark.parametrize(
    "code",
    [
        'import {spawn} from "node:child_process"; spawn("claude", ["-p", "hello"]);',
        'import * as cp from "child_process"; const opts = ["exec", "-"]; cp.execFile("/opt/codex", opts);',
        'import {exec as launch} from "node:child_process"; launch("codex exec -");',
        'const {spawn: launch} = require("node:child_process"); launch("claude", ["--print", "hello"]);',
    ],
)
def test_js_recognizes_cli_generation(code):
    assert len(analyze_javascript(code).model_lines) == 1


@pytest.mark.parametrize(
    "call",
    [
        '["claude", "mcp", "list"]',
        '["codex", "exec", "--help"]',
        '["codex", "login"]',
        '["echo", "claude", "-p"]',
        '["different", "exec"]',
    ],
)
def test_python_does_not_count_non_generation_commands(call):
    assert not analyze_python(f"import subprocess\nsubprocess.run({call})").model_lines


@pytest.mark.parametrize(
    "call",
    [
        'spawn("claude", ["--version"])',
        'spawn("codex", ["exec", "--help"])',
        'spawn("echo", ["claude", "-p"])',
        'spawn("codex", ["login"])',
    ],
)
def test_js_does_not_count_non_generation_commands(call):
    assert not analyze_javascript('import {spawn} from "node:child_process"; ' + call).model_lines


def test_python_cli_wrapper_with_injected_subprocess():
    code = dedent("""\
        import subprocess

        class Runner:
            def __init__(self, run=subprocess.run):
                self.transport = run

            def launch(self, args):
                command = args
                return self.transport(command, timeout=4)

            def request(self):
                argv = ["codex", "exec", "-"]
                return self.launch(argv)
    """)
    result = analyze_python(code)
    assert len(result.model_lines) == 1
    assert not any(rule == "PC001" for rule, _ in result.hits)


def test_js_child_timeout_is_recognized():
    found = analyze_javascript(
        'import {spawn} from "node:child_process";spawn("codex", ["exec", "-"], {timeout: 5000});'
    )
    assert found.model_lines == [1] and ("PC001", 1) not in found.hits


def test_langchain_offline_fake_graph_has_no_model_call():
    code = dedent("""\
        from langchain.agents import create_agent
        from langchain_core.language_models.fake_chat_models import FakeListChatModel
        fake = FakeListChatModel(responses=["hello"])
        create_agent(model=fake).invoke({"messages": []})
        graph = create_agent(model=fake)
        graph.invoke({"messages": []})
        fake.invoke("hello")
    """)
    assert not analyze_python(code).model_lines


def test_langchain_model_in_class_has_enclosing_async_timeout():
    code = dedent("""\
        import asyncio
        from langchain.chat_models import init_chat_model

        class Service:
            def __init__(self):
                self.engine = init_chat_model("snapshot")

            async def ask(self, prompt):
                return await asyncio.wait_for(self.engine.ainvoke(prompt), timeout=15)
    """)
    found = analyze_python(code)
    assert len(found.model_lines) == 1
    assert ("PC001", found.model_lines[0]) not in found.hits


def test_js_post_to_realtime_call_endpoint_is_counted_but_credentials_endpoint_is_not():
    source = (
        'fetch("https://api.openai.com/v1/realtime/calls", {method: "POST", body});\n'
        'fetch("https://api.openai.com/v1/realtime/client_secrets", {method: "POST", body});'
    )
    found = analyze_javascript(source)
    assert found.model_lines == [1]
    assert ("PC001", 1) in found.hits
    assert ("PC001", 2) not in found.hits


def test_js_open_ended_for_loop_is_detected():
    source = 'import { generateText } from "ai";\nfor (;;) { await generateText({prompt}); }'
    assert ("PC009", 2) in analyze_javascript(source).hits


def test_langchain_agent_with_a_real_sdk_model_keeps_model_coverage():
    code = dedent("""\
        from langchain.agents import create_agent
        from langchain_openai import ChatOpenAI
        model = ChatOpenAI(model="snapshot", timeout=30)
        graph = create_agent(model=model)
        graph.invoke({"messages": []})
    """)
    found = analyze_python(code)
    assert found.model_lines == [5]
    assert ("PC001", 5) not in found.hits


@pytest.mark.parametrize(
    "program,flags",
    [
        ("claude", ["-p", "offline prompt"]),
        ("codex", ["exec", "-"]),
        ("ollama", ["run", "local-model"]),
    ],
)
@pytest.mark.parametrize("launcher", ["run", "Popen", "check_output", "create_subprocess_exec"])
@pytest.mark.parametrize("shape", ["variable", "which", "built-list", "helper"])
def test_python_resolves_cli_program_and_argv(program, flags, launcher, shape):
    if shape == "variable":
        setup = f"program = {program!r}\nalias = program\nargv = [alias, *{flags!r}]\n"
    elif shape == "which":
        setup = f"from shutil import which as find\nprogram = find({program!r})\nargv = [program, *{flags!r}]\n"
    elif shape == "built-list":
        setup = f"""program = {program!r}
argv = []
alias = argv
alias.append(program)
argv += [{flags[0]!r}]
argv.extend({flags[1:]!r})
"""
    else:
        setup = f"""import shutil as shell_tools
def executable():
    return shell_tools.which({program!r})
def assemble(binary, options):
    result = [binary]
    result.extend(options)
    return result
argv = assemble(executable(), {flags!r})
"""
    if launcher == "create_subprocess_exec":
        call = "from asyncio import create_subprocess_exec as start\ndef launch():\n    return start(*argv)\n"
    else:
        call = f"from subprocess import {launcher} as start\nstart(argv)\n"
    source = setup + call
    found = analyze_python(source)
    assert found.model_lines == [len(source.splitlines())]


def test_async_cli_accepts_program_and_separately_splatted_flags():
    source = dedent("""\
        import asyncio
        import shutil
        program = shutil.which(cmd="ollama")
        flags = ["run"]
        flags.append("local-model")
        async def generate():
            return await asyncio.create_subprocess_exec(program, *flags)
    """)
    assert analyze_python(source).model_lines == [7]


def test_cli_helper_propagates_keywords_and_default_program():
    source = dedent("""\
        import subprocess
        def build(*, binary="claude", prompt="offline"):
            return binary, "-p", prompt
        argv = build(prompt="a")
        subprocess.run(args=argv)
    """)
    assert analyze_python(source).model_lines == [5]


def test_cli_tracks_separate_positional_argv_from_a_helper():
    source = dedent("""\
        import asyncio
        from shutil import which
        def binary():
            return which("codex")
        def args():
            return ["exec", "-"]
        asyncio.create_subprocess_exec(binary(), *args())
    """)
    assert analyze_python(source).model_lines == [7]


def test_cli_rejects_non_model_program_passed_into_a_helper():
    source = dedent("""\
        import subprocess
        import shutil
        fallback = shutil.which("claude")
        def argv(program):
            return [program, "-p"]
        subprocess.run(argv("echo"))
    """)
    assert not analyze_python(source).model_lines


def test_cli_does_not_use_old_argv_after_a_mutation():
    source = dedent("""\
        from subprocess import check_output
        from shutil import which
        program = which("codex")
        argv = [program, "exec", "-"]
        argv[1] = "login"
        check_output(argv)
    """)
    assert not analyze_python(source).model_lines


@pytest.mark.parametrize(
    "command",
    [
        '["ollama", "list"]',
        '["ollama", "serve"]',
        '["ollama", "run"]',
        '["ollama", "run", "--help"]',
        '["codex", "app-server"]',
    ],
)
def test_cli_does_not_grade_management_commands(command):
    assert not analyze_python(f"import subprocess\nsubprocess.Popen({command})").model_lines


def test_node_cli_also_recognizes_ollama_run():
    result = analyze_javascript(
        'import {spawn} from "node:child_process"; spawn("ollama", ["run", "local-model"]);'
    )
    assert result.model_lines == [1]


def test_asyncio_subprocess_module_import_and_locally_built_argv():
    source = dedent("""\
        import asyncio.subprocess as processes
        from shutil import which
        async def generate():
            binary = which("ollama")
            argv = []
            argv.append(binary)
            argv.extend(("run", "local-model"))
            return await processes.create_subprocess_exec(*argv)
    """)
    assert analyze_python(source).model_lines == [8]


def test_cli_helper_can_read_program_and_flags_from_module_bindings():
    source = dedent("""\
        import subprocess
        from shutil import which as find
        PROGRAM = find("codex")
        FLAGS = ("exec", "-")
        def assemble():
            return PROGRAM, *FLAGS
        subprocess.run(assemble())
    """)
    assert analyze_python(source).model_lines == [7]


def test_cli_global_alias_cycle_is_ignored_within_static_budget():
    source = dedent("""\
        import subprocess
        PROGRAM = ALIAS
        ALIAS = PROGRAM
        def assemble():
            return PROGRAM, "-p"
        subprocess.run(assemble())
    """)
    assert not analyze_python(source).model_lines


@pytest.mark.parametrize(
    "body",
    [
        "not-a-gateway-key",
        "eval-12345678901234567890",
        "fake-" + synthetic_credential(""),
        "dummy-" + synthetic_credential(""),
        "test-" + synthetic_credential(""),
        "example-" + synthetic_credential(""),
        "xxx-" + synthetic_credential(""),
        "9" * 48,
        "0123456789" * 5,
        "AbCdEf" * 8,
    ],
)
def test_pc008_rejects_obvious_placeholders_in_python_and_js(body):
    value = "sk-" + body
    assert not any(rule == "PC008" for rule, _ in analyze_python(f'token = "{value}"').hits)
    assert not any(rule == "PC008" for rule, _ in analyze_javascript(f'const token = "{value}";').hits)


@pytest.mark.parametrize(
    "language,source,expected",
    [
        (
            "py",
            'messages = [{"role":"user","content":f"Use case {req.body}"}]\n'
            "answer = client.responses.create(input=messages)\ninstructions = answer.output_text",
            False,
        ),
        (
            "py",
            'instructions = req.body\nclient.responses.create(input=[{"role":"user","content":instructions}])',
            False,
        ),
        ("py", 'rules = req.body\nclient.responses.create(instructions=rules, input="go")', True),
        ("py", 'client.responses.create(input=[{"content":req.body, "role":"developer"}])', True),
        ("py", 'client.responses.create(input=[{"role":"system","content":req.body}])', True),
        (
            "js",
            'const instructions = req.body;\ngenerateText({messages:[{content:instructions,role:"user"}]});',
            False,
        ),
        ("js", 'generateText({messages:[{extra: true,content: req.body, role:"developer"}]});', True),
        ("js", 'generateText({system:req.body,prompt:"go"});', True),
    ],
)
def test_pc006_requires_request_data_at_a_privileged_sink(language, source, expected):
    result = analyze_python(PY + source) if language == "py" else analyze_javascript(JS + source)
    assert any(rule == "PC006" for rule, _ in result.hits) is expected


@pytest.mark.parametrize("role,expected", [("system", True), ("developer", True), ("human", False)])
def test_pc006_distinguishes_privileged_prompt_template_roles(role, expected):
    source = dedent(f"""\
        from langchain_core.prompts import ChatPromptTemplate
        messages = [("{role}", f"Use case: {{req.body}}")]
        prompt = ChatPromptTemplate.from_messages(messages)
    """)
    assert any(rule == "PC006" for rule, _ in analyze_python(source).hits) is expected


def test_pc005_guardrail_is_not_a_tool_execution_sink():
    source = (
        PY_RESPONSE + "guardrail.run(ToolInputGuardrailData(context=result.tool_calls[0].arguments))"
    )
    assert ("PC005", 4) not in analyze_python(source).hits


@pytest.mark.parametrize(
    "source",
    [
        "from pydantic_ai import Agent\na = Agent('openai:model')\na.run('hi')",
        "from pydantic_ai import Agent\nAgent('openai:model').run_sync('hi')",
        "from pydantic_ai import Agent as ModelAgent\nasync def task(a: ModelAgent[None, str]):\n    async with a.iter('hi'):\n        pass",
        "from crewai import Crew as Team\nteam = Team(agents=[])\nteam.kickoff_async()",
        "from agents import Runner as OpenAIRunner\nOpenAIRunner.run(starting_agent=agent, input='hi')",
        "import smolagents\na = smolagents.CodeAgent(model=model, tools=[])\na.run('hi')",
        "from llama_index.core.agent.workflow import FunctionAgent\na = FunctionAgent(llm=model)\na.run(user_msg='hi')",
        "from llama_index.core.agent.workflow import AgentWorkflow\na = AgentWorkflow.from_tools_or_functions([], llm=model)\na.run(user_msg='hi')",
        "from langgraph.prebuilt import create_react_agent\ngraph = create_react_agent('openai:model', [])\ngraph.invoke(data)",
        "from langgraph.graph import StateGraph\n"
        + PY
        + "def ask(state):\n    return "
        + PY_CALL
        + "\nworkflow = StateGraph(dict)\nworkflow.add_node('ask', ask)\ncompiled = workflow.compile()\ncompiled.invoke(data)",
    ],
)
def test_agent_framework_calls_are_detected(source):
    found = analyze_python(source)
    assert found.model_lines and found.transports[found.model_lines[-1]] == "framework"
    assert not any(
        line == found.model_lines[-1] and rule in {"PC001", "PC002", "PC003", "PC014"}
        for rule, line in found.hits
    )


@pytest.mark.parametrize(
    "source",
    [
        "from myqueue import Agent\nAgent().run('task')",
        "from langgraph.graph import StateGraph\ngraph = StateGraph(dict)\ngraph.add_node('work', lambda x: x)\ngraph.compile().invoke({})",
        "from pydantic_ai import Agent\nfrom pydantic_ai.models.test import TestModel\nAgent(TestModel()).run_sync('hi')",
    ],
)
def test_deterministic_framework_objects_are_not_model_calls(source):
    assert not analyze_python(source).model_lines


def test_options_unpacked_from_a_mutable_dictionary_are_recognized():
    source = PY + dedent("""\
        options = {"model": "snapshot", "input": "hi"}
        options["max_output_tokens"] = 100
        options.update({"timeout": 15, "max_retries": 0})
        client.responses.create(**options)
    """)
    assert not any(rule in {"PC001", "PC002", "PC003"} for rule, _ in analyze_python(source).hits)


def test_nested_settings_unpack_prevents_output_cap_false_alarm():
    code = dedent("""\
        from google import genai
        client = genai.Client()
        options = {}
        options["max_output_tokens"] = 200
        config = genai.types.GenerateContentConfig(**options)
        client.models.generate_content(model="snapshot", contents="hi", config=config)
    """)
    assert "PC003" not in {rule for rule, _ in analyze_python(code).hits}


def test_opaque_python_kwargs_do_not_prove_missing_options():
    code = PY + "client.responses.create(**get_provider_options())"
    assert not any(rule in {"PC001", "PC002", "PC003", "PC014"} for rule, _ in analyze_python(code).hits)


def test_js_route_budget_and_gateway_routing_are_recognized():
    source = JS + dedent("""\
        export const maxDuration = 60;
        export async function POST(request) {
            streamText({
                model: getLanguageModel(modelId),
                providerOptions: {
                    ...(modelConfig?.gatewayOrder && { gateway: { order: modelConfig.gatewayOrder } }),
                },
                onError() { reportError(); },
            });
        }
    """)
    assert not any(rule in {"PC001", "PC010", "PC014"} for rule, _ in analyze_javascript(source).hits)


def test_cli_stream_with_annotated_stdout_read_task_has_a_timeout():
    source = dedent("""\
        import asyncio

        async def generate():
            process = await asyncio.create_subprocess_exec("codex", "exec", "-", stdout=asyncio.subprocess.PIPE)
            stdout = process.stdout
            async def read():
                read_task: asyncio.Task = asyncio.create_task(stdout.readline())
                return await asyncio.wait({read_task}, timeout=10)
            return await read()
    """)
    found = analyze_python(source)
    assert found.model_lines == [4] and ("PC001", 4) not in found.hits


def test_destructured_request_field_reaches_only_explicit_system_slot():
    prefix = JS + "const { system: requestedSystem, messages } = await req.json();\n"
    assert ("PC006", 3) in analyze_javascript(
        prefix + "generateText({system: requestedSystem, messages});"
    ).hits
    assert not any(
        rule == "PC006"
        for rule, _ in analyze_javascript(
            prefix + 'generateText({messages: [{role:"user", content: requestedSystem}]});'
        ).hits
    )


def test_tool_names_without_model_provenance_do_not_raise_pc005():
    python = (
        PY
        + "client.responses.create(input='hi')\nfor tool_call in config.tool_calls:\n    run_tool(tool_call.arguments)"
    )
    javascript = (
        JS + 'generateText({prompt:"hi"});\nconst args = config.toolCalls[0].args;\nrunTool(args);'
    )
    assert "PC005" not in {rule for rule, _ in analyze_python(python).hits}
    assert "PC005" not in {rule for rule, _ in analyze_javascript(javascript).hits}


def test_pc008_skips_the_aws_documentation_example():
    fixture = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    assert not any(rule == "PC008" for rule, _ in analyze_python(f'token = "{fixture}"').hits)
    assert not any(rule == "PC008" for rule, _ in analyze_javascript(f'const token = "{fixture}";').hits)


def test_unused_system_role_objects_do_not_trigger_pc006():
    py = PY + 'audit = {"role": "system", "content": req.body}\nclient.responses.create(input="hello")'
    js = JS + 'const audit = {role:"system",content:req.body};\ngenerateText({prompt:"hello"});'
    assert not any(rule == "PC006" for rule, _ in analyze_python(py).hits)
    assert not any(rule == "PC006" for rule, _ in analyze_javascript(js).hits)


def test_system_role_object_in_a_forwarded_array_triggers_pc006():
    py = (
        PY
        + 'rules = {"role": "system", "content": req.body}\nmessages = [rules]\nclient.responses.create(input=messages)'
    )
    js = (
        JS
        + 'const rules = {role:"system",content:req.body};\nconst messages = [rules];\ngenerateText({messages});'
    )
    assert ("PC006", 3) in analyze_python(py).hits
    assert ("PC006", 2) in analyze_javascript(js).hits
