from textwrap import dedent

import pytest
from conftest import synthetic_credential

from prodcheck.js_scan import analyze_javascript
from prodcheck.python_scan import analyze_python
from prodcheck.scanner import scan_path

JS_CLIENTS = [
    ("openai", "OpenAI", "chat.completions.create"),
    ("@anthropic-ai/sdk", "Anthropic", "messages.create"),
    ("@google/genai", "GoogleGenAI", "models.generateContent"),
    ("ollama", "Ollama", "chat"),
    ("groq-sdk", "Groq", "chat.completions.create"),
    ("@mistralai/mistralai", "Mistral", "chat.complete"),
    ("cohere-ai", "CohereClientV2", "chat"),
]


@pytest.mark.parametrize("package,export,method", JS_CLIENTS)
@pytest.mark.parametrize(
    "binding",
    [
        'import Anything from "{package}";',
        'import {{ {export} as Anything }} from "{package}";',
        'import {{ default as Anything }} from "{package}";',
        'const Anything = require("{package}");',
        'const {{ {export}: Anything }} = require("{package}");',
        'const Anything = require("{package}").{export};',
    ],
)
def test_js_sdk_import_alias_and_instance(package, export, method, binding):
    source = binding.format(package=package, export=export) + dedent(f"""\
        \nclass Provider {{
            constructor() {{
                const transport = new Anything({{apiKey: process.env.KEY}});
                this.gateway = transport;
            }}
            request(prompt) {{
                return this.gateway.{method}({{prompt}});
            }}
        }}
        """)
    result = analyze_javascript(source)
    assert result.model_lines == [8]


def test_js_commonjs_anthropic_multiple_methods_and_shadowed_client():
    source = dedent("""\
        const AnthropicAI = require("@anthropic-ai/sdk");
        class Provider {
            constructor() {
                let anthropic = new AnthropicAI({});
                this.anthropic = anthropic;
            }
            create() { return this.anthropic.messages.create({}); }
            stream() { return this.anthropic.messages.stream({}); }
        }
        class Mail {
            constructor() { this.anthropic = new MailService(); }
            create() { return this.anthropic.messages.create({}); }
        }
        function site() {
            const AnthropicAI = MailService;
            const instance = new AnthropicAI();
            instance.messages.create({});
        }
        """)
    assert analyze_javascript(source).model_lines == [7, 8]


def test_js_legacy_sdk_client_returned_from_local_factory():
    source = dedent("""\
        import {OpenAIApi as Connector} from "openai";
        function build() {
            const connection = new Connector();
            return connection;
        }
        const runner = build();
        runner.createChatCompletion({messages});
        runner.listModels();
        """)
    assert analyze_javascript(source).model_lines == [7]


def test_js_sdk_namespace_and_direct_module_function():
    source = dedent("""\
        import * as Utilities from "@google/genai";
        import service from "ollama";
        const a = new Utilities.GoogleGenAI({});
        a.models.generateContent({});
        service.generate({});
        service.list();
        a.models.get({});
        """)
    assert analyze_javascript(source).model_lines == [4, 5]


@pytest.mark.parametrize(
    "import_line,expr,method",
    [
        ("from openai import OpenAI as A", "A()", "chat.completions.create"),
        ("import openai as A", "A.AsyncOpenAI()", "responses.create"),
        ("from anthropic import Anthropic as A", "A()", "messages.create"),
        ("import anthropic as A", "A.AsyncAnthropic()", "messages.stream"),
        ("from google import genai as A", "A.Client()", "models.generate_content"),
        ("import google.genai as A", "A.Client()", "aio.models.generate_content"),
        ("from ollama import Client as A", "A()", "chat"),
        ("from groq import AsyncGroq as A", "A()", "chat.completions.create"),
        ("from mistralai import Mistral as A", "A()", "chat.complete"),
        ("from cohere import ClientV2 as A", "A()", "chat"),
    ],
)
def test_python_sdk_alias_and_instance_attribute(import_line, expr, method):
    source = import_line + dedent(f"""\
        \nclass Provider:
            def __init__(self):
                origin = {expr}
                self.gateway = origin

            def request(self):
                return self.gateway.{method}(model="label")
        """)
    assert analyze_python(source).model_lines == [8]


def test_python_dot_import_without_alias_and_legacy_module_call():
    source = dedent("""\
        import google.genai
        from openai import ChatCompletion as A
        service = google.genai.Client()
        service.models.generate_content(model="name")
        A.create(model="name")
        service.models.get(model="name")
        """)
    assert analyze_python(source).model_lines == [4, 5]


def test_python_sdk_factory_uses_inherited_method_and_local_import():
    source = dedent("""\
        class Shared:
            def get_client(self):
                import openai as provider
                return provider.OpenAI()

        class Chat(Shared):
            def execute(self):
                upstream = self.get_client()
                return upstream.chat.completions.create(model="name")
        """)
    assert analyze_python(source).model_lines == [9]


def test_static_provider_http_endpoint_only_counts_model_requests():
    source = dedent("""\
        fetch("https://api.openai.com/v1/chat/completions", {method: "POST"});
        fetch("https://api.openai.com/v1/chat/completions");
        fetch("https://api.openai.com/v1/models", {method: "POST"});
        fetch("https://some.example/v1/chat/completions", {method: "POST"});
        """)
    assert analyze_javascript(source).model_lines == [1]


@pytest.mark.parametrize("prop", ["placeholder", "defaultValue", "label", "aria-label", "helperText"])
@pytest.mark.parametrize("expression", [False, True])
def test_js_ui_property_is_not_a_credential(prop, expression):
    key = synthetic_credential()
    literal = '{"' + key + '"}' if expression else '"' + key + '"'
    source = f"const field = <Input {prop}={literal}/>;"
    assert not analyze_javascript(source).hits


@pytest.mark.parametrize(
    "source",
    [
        'const field = <Input placeholder="sk-myApiKeyToAccessMyChromaInstance" />;',
        'const copy = "{key}"; const field = <Input placeholder={{copy}} />;',
        'const field = <Label>{{"{key}"}}</Label>;',
        'const field = t("{key}");',
        'const field = defineField({{helperText: "{key}"}});',
        'const docs = `\nExample\n\\\x60\\\x60\\\x60js\n"{key}"\n\\\x60\\\x60\\\x60\n`;',
    ],
)
def test_js_ui_copy_translations_and_docs_are_ignored(source):
    assert not analyze_javascript(source.format(key=synthetic_credential())).hits


def test_js_key_used_both_in_ui_and_client_is_detected():
    source = f'''import OpenAI from "openai";
const copy = "{synthetic_credential()}";
const field = <Input placeholder={{copy}} />;
const service = new OpenAI({{apiKey:copy}});
service.responses.create({{input:"hello"}});
'''
    assert ("PC008", 2) in analyze_javascript(source).hits


@pytest.mark.parametrize("word", ["my", "your", "example", "sample", "here", "placeholder"])
def test_credential_placeholder_words_require_a_word_boundary(word):
    key = synthetic_credential("")
    fake = f"sk-{key}-{word}"
    assert not analyze_python(f'token = "{fake}"').hits
    assert not analyze_javascript(f'const token = "{fake}";').hits


def test_python_translations_and_docstrings_are_not_credentials():
    key = synthetic_credential()
    source = f'"Usage text {key}"\nfield = Field(description="{key}")\nlabel = gettext("{key}")\n'
    assert not analyze_python(source).hits
    assert ("PC008", 4) in analyze_python(source + f'client = Service(api_key="{key}")').hits


def test_repository_copy_sources_never_report_secrets_even_with_examples_enabled(tmp_path):
    for name in ("docs/snippet.ts", "i18n/en.ts", "README.md", ".env.example", "app.ts"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(f'export const key = "{synthetic_credential()}";\n', encoding="utf-8")
    report = scan_path(tmp_path, include_examples=True).report
    assert [(finding.rule_id, finding.path) for finding in report.findings] == [("PC008", "app.ts")]


def test_typed_ts_ui_copy_with_kebab_case_property_is_ignored():
    source = f'const copy: string = "{synthetic_credential()}";\nconst field = <Input helper-text={{copy}} />;'
    assert not analyze_javascript(source).hits


def test_python_hint_only_alias_does_not_hide_a_key_used_by_the_client():
    source = dedent(f"""\
        def settings():
            hint: str = "{synthetic_credential()}"
            field = Input(placeholder=hint)
        """)
    assert not analyze_python(source).hits
    assert ("PC008", 2) in analyze_python(source + "    service = Service(api_key=hint)\n").hits


def test_request_schema_template_selection_is_not_an_identity_function():
    source = dedent("""\
        import { generateText } from 'ai';
        export async function POST(request) {
            const parsed = await parseSelection(request);
            const { template, message } = parsed.data;
            const rules = serverTemplate(template);
            generateText({system: rules, prompt: message});
            generateText({system: `Explain the file: ${message}`});
        }
        """)
    result = analyze_javascript(source)
    assert {(rule, line) for rule, line in result.hits if rule == "PC006"} == {("PC006", 7)}


@pytest.mark.parametrize(
    "growth, expected",
    [("", False), ("prompts.push(output);", True)],
)
def test_js_finite_array_batch_is_distinct_from_growing_work_queue(growth, expected):
    source = dedent(f"""\
        import OpenAI from 'openai';
        const client = new OpenAI();
        const prompts = ['one', 'two'];
        for (const prompt of prompts) {{
            const output = await client.responses.create({{input: prompt}});
            {growth}
        }}
        """)
    assert (("PC009", 4) in analyze_javascript(source).hits) is expected


def test_python_finite_chunk_batch_is_distinct_from_a_self_replenishing_queue():
    source = dedent("""\
        from openai import OpenAI
        client = OpenAI()
        prompts = split_into_chunks(text)
        for prompt in prompts:
            client.responses.create(input=prompt)
        while prompts:
            result = client.responses.create(input=prompts.pop())
            prompts.extend(result.follow_ups)
        """)
    assert {(rule, line) for rule, line in analyze_python(source).hits if rule == "PC009"} == {
        ("PC009", 6)
    }


def test_absence_of_a_local_rate_check_is_reported_as_medium(tmp_path):
    (tmp_path / "route.ts").write_text(
        "import OpenAI from 'openai';\n"
        "const client = new OpenAI();\n"
        "export async function POST(request) { return client.responses.create({input:'hello'}); }\n",
        encoding="utf-8",
    )
    report = scan_path(tmp_path).report
    hits = [finding for finding in report.findings if finding.rule_id == "PC013"]
    assert len(hits) == 1
    assert hits[0].severity == "medium"
    assert "middleware" in hits[0].why


def test_anthropic_session_event_subscription_is_not_model_generation():
    source = dedent("""\
        import Vendor from '@anthropic-ai/sdk';
        const client = new Vendor();
        for (let attempt = 0; attempt <= RECONNECTS; attempt++) {
            const events = await client.beta.sessions.events.stream(sessionId);
        }
        client.messages.stream({model, messages});
        """)
    result = analyze_javascript(source)
    assert result.model_lines == [6]
    assert not any(rule == "PC009" for rule, _ in result.hits)


@pytest.mark.parametrize("module", ["./client", "@/client"])
def test_repository_scan_resolves_named_imported_sdk_clients(tmp_path, module):
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions":{"paths":{"@/*":["./*"]}}}',
        encoding="utf-8",
    )
    (tmp_path / "client.ts").write_text(
        'import OpenAI from "openai";\n'
        "export const service = new OpenAI({timeout: 2500, maxRetries: 2});\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        f'import {{ service as imported }} from "{module}";\n'
        'imported.beta.threads.runs.stream("thread", {assistant_id: agent});\n'
        'imported.beta.threads.messages.create("thread", {role: "user", content: input});\n'
        'imported.beta.threads.runs.submitToolOutputsStream("thread", "run", {tool_outputs: outputs});\n',
        encoding="utf-8",
    )
    report = scan_path(tmp_path).report
    assert report.model_calls == 2
    findings = {(finding.rule_id, finding.line) for finding in report.findings}
    assert ("PC010", 2) in findings and ("PC010", 4) in findings
    assert ("PC003", 2) in findings and ("PC003", 4) not in findings
    assert {"PC001", "PC002", "PC006", "PC014"}.isdisjoint(rule for rule, _ in findings)


def test_project_import_resolver_does_not_assume_client_type_or_read_ignored_files(tmp_path):
    (tmp_path / "app.ts").write_text(
        'import { client } from "./client";\nclient.responses.create({input});\n',
        encoding="utf-8",
    )
    client = tmp_path / "client.ts"
    client.write_text("export const client = fake();\n", encoding="utf-8")
    assert scan_path(tmp_path).report.model_calls == 0
    client.write_text(
        'import OpenAI from "openai";\nexport const client = new OpenAI();\n',
        encoding="utf-8",
    )
    (tmp_path / "prodcheck.toml").write_text('ignore = ["client.ts"]\n', encoding="utf-8")
    assert scan_path(tmp_path).report.model_calls == 0


@pytest.mark.parametrize("option", ["experimental_telemetry", "telemetry"])
def test_vercel_telemetry_covers_only_the_configured_model_call(option):
    result = analyze_javascript(
        'import { generateText } from "ai";\n'
        f"generateText({{model, prompt, {option}: {{isEnabled: true}}}});\n"
        f"generateText({{model, prompt, {option}: {{isEnabled: false}}}});\n"
    )
    assert result.model_lines == [2, 3]
    assert {line for rule, line in result.hits if rule == "PC012"} == {3}
