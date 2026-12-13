"""Shared scanner result and model option helpers."""

import re
from dataclasses import dataclass, field

TIMEOUT = {"timeout", "request_timeout", "timeout_ms", "abortSignal", "signal", "deadline"}
RETRY = {"max_retries", "maxRetries", "retry", "retry_config", "retryConfig", "retries", "with_retry"}
TOKENS = {
    "max_tokens",
    "max_output_tokens",
    "max_completion_tokens",
    "maxTokens",
    "maxOutputTokens",
    "maxCompletionTokens",
    "max_new_tokens",
    "max_new_tokens_to_sample",
    "num_predict",
}
FALLBACK = {
    "fallback",
    "fallbacks",
    "fallback_model",
    "fallbackModel",
    "fallback_models",
    "fallbackModels",
    "with_fallbacks",
}
MODEL = {"model", "model_name", "model_id", "modelName", "modelId"}
MOVING = re.compile(
    r"(?i)(?:[-_.:/](?:latest|preview|auto)$|^(?:latest|default|auto)$|"
    r"(?:^|/)(?:gpt-(?:4o|4\.1|[56](?:\.\d+)?)(?:-(?:mini|nano|pro|astra|sol|terra|luna))?"
    r"|o[134](?:-mini|-pro)?)$)"
)
USER_NAME = re.compile(
    r"(?i)(?:^|\b)(?:req(?:uest)?|user_?(?:input|message|query|prompt|text)|untrusted|"
    r"body|question|query|userInput|userMessage|userPrompt|userText|inputText)(?:\b|$)"
)
RETRIEVAL = re.compile(
    r"(?i)^(?:retriev\w*|documents|docs|search_?results|matches|rag_?context|chunks|contexts)$"
)
BUDGET = re.compile(
    r"(?i)(?:rate_?limit|limiter|throttle|enforce_?(?:rate|budget|quota)|token_?budget|"
    r"cost_?limit|quota|budget|allowance)"
)
LOG = re.compile(
    r"(?i)(?:^|\.)(?:logging|logger|tracer|telemetry|logfire|langsmith|console|"
    r"trace|trace_?llm|log_?llm|log(?:info|debug|warning|error))(?=\.|$)"
)
LOOP_BUDGET = re.compile(
    r"(?i)(?:max_?(?:steps|iter(?:ation)?s|turns|rounds)|remaining|budget|stepCountIs)"
)


@dataclass
class Analysis:
    breakpoint_stages: set[str] = field(default_factory=set)
    limits: set[str] = field(default_factory=set)
    transports: dict[int, str] = field(default_factory=dict)
    hits: set[tuple[str, int]] = field(default_factory=set)
    considered: set[str] = field(default_factory=set)
    passed: set[str] = field(default_factory=set)
    comments: list[tuple[int, str]] = field(default_factory=list)
    model_lines: list[int] = field(default_factory=list)
    patches: dict[tuple[str, int], list[tuple[int, str]]] = field(default_factory=dict)

    def add(self, rule: str, line: int) -> None:
        self.hits.add((rule, line))

    def option(
        self,
        rule: str,
        line: int,
        missing: bool,
        patch: tuple[int, str] | None = None,
        *,
        verified: bool = True,
    ) -> None:
        self.considered.add(rule)
        if missing:
            self.add(rule, line)
            if patch is not None:
                self.patches.setdefault((rule, line), []).append(patch)
        elif verified:
            self.passed.add(rule)
