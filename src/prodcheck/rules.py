"""Rule metadata shared by every output surface."""

from dataclasses import dataclass

OWASP_YEAR = "2026"
OWASP_URL = "https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026"
CATEGORIES = ("Reliability", "Security", "Cost", "Quality")
WEIGHTS = {"high": 10, "medium": 5, "low": 2}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    owasp: str
    why: str
    python: str
    javascript: str

    def fix(self, language: str) -> str:
        return self.javascript if language == "javascript" else self.python


RULES = {
    rule.id: rule
    for rule in (
        Rule(
            "PC001",
            "Model call has no explicit timeout",
            "medium",
            "Reliability",
            "LLM06:2026",
            "A stalled provider can hold a worker or HTTP request open.",
            "client = OpenAI(timeout=30.0)",
            "await generateText({ model, prompt, abortSignal: AbortSignal.timeout(30000) });",
        ),
        Rule(
            "PC002",
            "Model call has no explicit retry policy",
            "medium",
            "Reliability",
            "LLM06:2026",
            "Transient failures need bounded retries that fit within the request budget.",
            "client = OpenAI(max_retries=2)",
            "await generateText({ model, prompt, maxRetries: 2 });",
        ),
        Rule(
            "PC003",
            "Model call has no output limit",
            "medium",
            "Cost",
            "LLM06:2026",
            "A response without an explicit output limit can consume the request's latency and token budget.",
            "client.responses.create(model=model, input=prompt, max_output_tokens=512)",
            "await generateText({ model, prompt, maxOutputTokens: 512 });",
        ),
        Rule(
            "PC004",
            "Model JSON is parsed without error handling",
            "high",
            "Quality",
            "LLM10:2026",
            "Malformed or unexpected model JSON can break the request path.",
            "try:\n    result = Answer.model_validate_json(model_output)\nexcept ValidationError:\n    return fallback",
            "const result = answerSchema.safeParse(modelOutput);\nif (!result.success) return fallback;",
        ),
        Rule(
            "PC005",
            "Model tool arguments are used without validation",
            "high",
            "Security",
            "LLM03:2026",
            "Tools can receive unexpected fields or values and act outside the intended constraints.",
            "args = ToolArguments.model_validate(model_args)\nreturn lookup(item_id=args.item_id)",
            "const args = toolArgsSchema.parse(modelArgs);\nreturn lookup(args.itemId);",
        ),
        Rule(
            "PC006",
            "Request input is embedded in a system prompt",
            "high",
            "Security",
            "LLM01:2026",
            "Putting user data in a privileged message blurs the instruction boundary.",
            'messages = [{"role": "system", "content": SYSTEM},\n            {"role": "user", "content": user_input}]',
            "await generateText({ model, system: SYSTEM, prompt: userInput });",
        ),
        Rule(
            "PC007",
            "Model output reaches a code, command, or SQL sink",
            "high",
            "Security",
            "LLM10:2026",
            "Interpreting model output as instructions lets an untrusted response control execution.",
            'item_id = Answer.model_validate_json(model_output).item_id\ncursor.execute("SELECT name FROM items WHERE id = ?", (item_id,))',
            'const { itemId } = answerSchema.parse(modelOutput);\nawait db.query("SELECT name FROM items WHERE id = $1", [itemId]);',
        ),
        Rule(
            "PC008",
            "Possible hard-coded secret",
            "high",
            "Security",
            "LLM02:2026",
            "A credential committed to source can be recovered by anyone with access to that source.",
            'api_key = os.environ["OPENAI_API_KEY"]  # Rotate the exposed key.',
            "const apiKey = process.env.OPENAI_API_KEY; // Rotate the exposed key.",
        ),
        Rule(
            "PC009",
            "Agent loop has no recognizable iteration limit",
            "high",
            "Cost",
            "LLM06:2026",
            "An open-ended model loop can exhaust its request or service budget.",
            "for _ in range(max_steps):\n    if agent_step():\n        break",
            "for (let step = 0; step < maxSteps; step++) {\n  if (await agentStep()) break;\n}",
        ),
        Rule(
            "PC010",
            "Model stream has no error handling",
            "medium",
            "Reliability",
            "LLM06:2026",
            "A failed stream can strand the caller after sending a partial response.",
            "try:\n    for chunk in client.messages.stream(**options):\n        send(chunk)\nexcept APIError:\n    handle_stream_error()",
            "const result = streamText({ model, prompt, onError: handleStreamError });",
        ),
        Rule(
            "PC011",
            "No model evals or tests detected",
            "low",
            "Quality",
            "LLM07:2026",
            "Changes to prompts and models can regress product behavior without a representative test set.",
            "prodcheck init-evals .\n# Replace the echo fixture with cases and checks for your app.",
            "prodcheck init-evals .\n# Replace the echo fixture with cases and checks for your app.",
        ),
        Rule(
            "PC012",
            "Model call has no recognized tracing or logging",
            "low",
            "Reliability",
            "LLM06:2026",
            "Without request-level telemetry it is hard to diagnose provider errors, latency, and excess use.",
            'with tracer.start_as_current_span("llm.request"):\n    result = call_model()',
            'await tracer.startActiveSpan("llm.request", async span => {\n  try { return await callModel(); } finally { span.end(); }\n});',
        ),
        Rule(
            "PC013",
            "No rate or budget limit is visible in the HTTP model handler",
            "medium",
            "Cost",
            "LLM06:2026",
            "Verify the request budget in the handler, shared middleware, or deployment configuration.",
            "await enforce_rate_limit(principal_id)\nreturn await call_model()",
            "await enforceRateLimit(principal.id);\nreturn await callModel();",
        ),
        Rule(
            "PC014",
            "Model uses a moving alias or has no explicit fallback",
            "medium",
            "Reliability",
            "LLM04:2026",
            "A moving model alias can change behavior and a single route can fail during an outage.",
            'model = os.environ["PINNED_MODEL_ID"]\nfallback = os.environ["FALLBACK_MODEL_ID"]',
            "const model = process.env.PINNED_MODEL_ID;\nconst fallback = process.env.FALLBACK_MODEL_ID;",
        ),
        Rule(
            "PC015",
            "Unbounded retrieval output is inserted into a prompt",
            "medium",
            "Quality",
            "LLM06:2026",
            "Uncapped retrieval context can crowd out instructions or exceed a model's context budget.",
            'context = "\\n".join(documents[:5])[:4000]\nresponse = call_model(prompt=f"Context: {context}")',
            'const context = documents.slice(0, 5).join("\\n").slice(0, 4000);\nawait generateText({ model, prompt: context });',
        ),
    )
}
