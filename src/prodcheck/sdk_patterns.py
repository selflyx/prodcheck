"""Model-producing SDK methods, separated from metadata and management calls."""

import re

JS_PACKAGES = {
    "openai": "openai",
    "@anthropic-ai/sdk": "anthropic",
    "anthropic": "anthropic",
    "@google/genai": "google",
    "@google/generative-ai": "google",
    "ollama": "ollama",
    "groq-sdk": "groq",
    "groq": "groq",
    "@mistralai/mistralai": "mistral",
    "mistralai": "mistral",
    "mistral": "mistral",
    "cohere-ai": "cohere",
    "cohere": "cohere",
    "litellm": "litellm",
    "langchain": "langchain",
    "ai": "vercel",
}

PY_PACKAGES = {
    "openai": "openai",
    "anthropic": "anthropic",
    "google.genai": "google",
    "google.generativeai": "google",
    "genai": "google",
    "ollama": "ollama",
    "groq": "groq",
    "mistralai": "mistral",
    "mistral": "mistral",
    "cohere": "cohere",
    "litellm": "litellm",
}

CHAT_COMPLETIONS = {"chat.completions.create"}
METHODS = {
    "openai": CHAT_COMPLETIONS
    | {
        "completions.create",
        "ChatCompletion.create",
        "Completion.create",
        "createChatCompletion",
        "createCompletion",
        "responses.create",
        "responses.stream",
        "responses.parse",
        "chat.completions.parse",
        "beta.chat.completions.parse",
        "beta.chat.completions.stream",
        "beta.messages.create",
    },
    "anthropic": {
        "messages.create",
        "messages.stream",
        "messages.parse",
        "beta.messages.create",
        "beta.messages.stream",
        "completions.create",
    },
    "google": {
        "generateContent",
        "generateContentStream",
        "models.generateContent",
        "models.generateContentStream",
        "generate_content",
        "generate_content_async",
        "generate_content_stream",
        "models.generate_content",
        "models.generate_content_stream",
        "aio.models.generate_content",
        "aio.models.generate_content_stream",
    },
    "ollama": {"chat", "generate"},
    "groq": CHAT_COMPLETIONS,
    "mistral": {
        "chat",
        "chat.complete",
        "chat.complete_async",
        "chat.stream",
        "chat.stream_async",
        "agents.complete",
        "agents.complete_async",
        "agents.stream",
        "fim.complete",
        "fim.complete_async",
    },
    "cohere": {"chat", "chat_stream", "chatStream", "generate", "generate_stream", "generateStream"},
    "litellm": {"completion", "acompletion"},
    "langchain": {
        "invoke",
        "ainvoke",
        "stream",
        "astream",
        "predict",
        "apredict",
        "generate",
        "agenerate",
    },
    "vercel": {"generateText", "streamText", "generateObject", "streamObject"},
}

CLIENTS = {
    "openai": {"OpenAIApi", "OpenAI", "AsyncOpenAI", "AzureOpenAI", "AsyncAzureOpenAI"},
    "anthropic": {
        "Anthropic",
        "AsyncAnthropic",
        "Client",
        "AsyncClient",
        "AnthropicBedrock",
        "AsyncAnthropicBedrock",
        "AnthropicVertex",
        "AsyncAnthropicVertex",
    },
    "google": {"GoogleGenAI", "GoogleGenerativeAI", "GenerativeModel", "Client"},
    "ollama": {"Ollama", "Client", "AsyncClient"},
    "groq": {"Groq", "AsyncGroq", "GroqClient", "Client", "AsyncClient"},
    "mistral": {"Mistral", "MistralClient", "MistralAsyncClient"},
    "cohere": {"CohereClient", "CohereClientV2", "Client", "AsyncClient", "ClientV2", "AsyncClientV2"},
}


def js_family(package: str) -> str:
    if package.startswith("@langchain/"):
        return "langchain"
    return JS_PACKAGES.get(package, "") or ("ollama" if package.startswith("ollama/") else "")


def py_provider(qualified: str) -> tuple[str, str]:
    for package, family in PY_PACKAGES.items():
        if qualified == package or qualified.startswith(package + "."):
            return family, qualified[len(package) :].lstrip(".")
    return "", ""


def is_method_candidate(method: str) -> bool:
    return any(
        method == target or method.endswith("." + target)
        for matches in METHODS.values()
        for target in matches
    )


def valid_client(family: str, export: str, *, javascript: bool = False) -> bool:
    if javascript and export in {"*", "default"}:
        return family in CLIENTS
    if family == "langchain":
        return bool(
            re.match(r"^(?:Chat|AzureChat|OpenAI|Anthropic|HuggingFace|Ollama|Cohere|Bedrock)", export)
        )
    return export in CLIENTS.get(family, ())
