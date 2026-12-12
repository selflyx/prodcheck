"""Static command recognition shared by the Python and JavaScript scanners."""

import ntpath
import shlex

DETECTION_PATTERNS = (
    "Python SDKs: OpenAI, Anthropic, Google GenAI / Generative AI, Ollama, Groq, Mistral, Cohere, "
    "LiteLLM, and LangChain",
    "TS/JS SDKs: OpenAI, Anthropic, Google GenAI / Generative AI, Ollama, Groq, Mistral, Cohere, "
    "LiteLLM, LangChain, and Vercel AI SDK",
    "Python agent frameworks: Pydantic AI, LangGraph, CrewAI, OpenAI Agents, smolagents, and LlamaIndex",
    "TS/JS HTTP: recognized literal provider generation endpoints via fetch POST",
    "CLI subprocesses: claude -p / claude --print, codex exec, and ollama run "
    "(Python subprocess/asyncio and Node child_process)",
)

PYTHON_EXEC_LAUNCHERS = {"asyncio.create_subprocess_exec", "asyncio.subprocess.create_subprocess_exec"}
PYTHON_LAUNCHERS = {
    *PYTHON_EXEC_LAUNCHERS,
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
    "asyncio.subprocess.create_subprocess_shell",
    "os.system",
    "os.popen",
}

NODE_LAUNCHERS = {"exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync"}


def cli_executable(word: str | None) -> str:
    if not word:
        return ""
    executable = ntpath.basename(word).lower()
    if executable.endswith((".exe", ".cmd", ".bat")):
        executable = executable[:-4]
    return executable if executable in {"claude", "codex", "ollama"} else ""


def provider_for_argv(argv: list[str | None]) -> str:
    provider = cli_executable(argv[0]) if len(argv) > 1 else ""
    args = argv[1:]
    if not provider or any(arg in {"--help", "-h", "--version", "-V"} for arg in args):
        return ""
    if provider == "claude" and any(arg in {"-p", "--print"} for arg in args):
        if args[0] not in {"mcp", "auth", "login", "update", "setup-token", "doctor"}:
            return provider
    if provider == "codex" and args[0] == "exec":
        return provider
    if provider == "ollama" and args[0] == "run" and len(args) >= 2:
        return provider
    return ""


def command_words(command: str) -> list[str | None]:
    try:
        return [item.strip("'\042") for item in shlex.split(command, posix=False)]
    except ValueError:
        return []
