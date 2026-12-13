"""Plain-language descriptions shared by the report, diagram and share cards."""

from dataclasses import dataclass, replace

from .models import Finding, Report
from .rules import WEIGHTS

REQUEST_NODES = ("user", "api", "model", "model-output", "code", "reply")
STAGE_NAMES = {
    "user": "User",
    "api": "Your API",
    "model": "Model",
    "model-output": "Model output",
    "code": "Your code",
    "reply": "Reply",
    "prompt": "User → prompt",
    "model-call": "API → model",
    "response": "Model → output",
    "read-output": "Output → code",
    "send-reply": "Code → reply",
    "agent-loop": "Agent loop",
    "tools": "Tools",
    "retrieval": "Retrieval",
    "operations": "Operations",
}


@dataclass(frozen=True)
class Check:
    stage: str
    title: str
    risk: str
    trigger: str
    action: str


CHECKS = {
    "PC001": Check(
        "model-call",
        "Set a model timeout",
        "If the model hangs, your app hangs.",
        "the model is slow",
        "Set a timeout on model requests.",
    ),
    "PC002": Check(
        "model-call",
        "Retry temporary model errors",
        "A brief provider error can fail the whole request.",
        "the provider has a temporary error",
        "Retry briefly within the request deadline.",
    ),
    "PC003": Check(
        "model-call",
        "Limit reply length",
        "Long replies can make requests slow and expensive.",
        "the model writes a very long reply",
        "Set a maximum reply length.",
    ),
    "PC004": Check(
        "read-output",
        "Handle unreadable replies",
        "A reply your code cannot read can crash the request.",
        "the model sends an unreadable reply",
        "Validate the reply and handle bad JSON.",
    ),
    "PC005": Check(
        "read-output",
        "Validate model inputs to tools",
        "Unexpected values from the model can make tools take the wrong action.",
        "the model sends unexpected tool inputs",
        "Validate inputs before running a tool.",
    ),
    "PC006": Check(
        "prompt",
        "Keep user text out of instructions",
        "A crafted message can change what the model is told to do.",
        "a crafted user message changes the instructions",
        "Put user text in its own message.",
    ),
    "PC007": Check(
        "read-output",
        "Keep replies out of commands",
        "A model reply can control actions that your code should control.",
        "a model reply is treated as a command",
        "Choose actions in code and validate inputs.",
    ),
    "PC008": Check(
        "operations",
        "Keep credentials out of source",
        "Someone with source access could reuse a saved credential.",
        "someone reuses a saved credential",
        "Rotate the credential and load it from a secret store.",
    ),
    "PC009": Check(
        "agent-loop",
        "Give the agent a stopping point",
        "An agent that keeps trying can run up cost and hold the request open.",
        "an agent keeps trying indefinitely",
        "Set a maximum number of steps.",
    ),
    "PC010": Check(
        "model-output",
        "Handle interrupted replies",
        "A broken connection can leave users waiting for the rest of a reply.",
        "a reply stops partway through",
        "Handle errors and tell the user the reply stopped.",
    ),
    "PC011": Check(
        "operations",
        "Test replies with real app cases",
        "A model or instruction change can quietly break an answer users rely on.",
        "a model change breaks a common answer",
        "Add repeatable tests for common requests.",
    ),
    "PC012": Check(
        "operations",
        "Log model timing and errors",
        "When a request fails, you may have no record of what went wrong.",
        "a failed request leaves no useful record",
        "Record timings and errors without user content.",
    ),
    "PC013": Check(
        "operations",
        "Limit calls per user",
        "Heavy use can run up the bill and slow the app for everyone.",
        "a burst of requests runs up the bill",
        "Give each user a request budget.",
    ),
    "PC014": Check(
        "model-call",
        "Pin the model and add a backup",
        "A model update or outage can break requests or change answers.",
        "the model changes or becomes unavailable",
        "Pin a model version and configure a fallback.",
    ),
    "PC015": Check(
        "retrieval",
        "Limit reference text",
        "Too much reference text can push out instructions or stop a request.",
        "reference text crowds out instructions",
        "Limit how much retrieved text is sent.",
    ),
}


@dataclass(frozen=True)
class Pin:
    number: int
    finding: Finding
    check: Check


def ranked_pins(report: Report) -> list[Pin]:
    sites: dict[str, set[tuple[str, int]]] = {}
    for item in report.findings:
        sites.setdefault(item.rule_id, set()).add((item.path, item.line))
    reach = {rule: len(locations) for rule, locations in sites.items()}
    ordered = sorted(
        report.findings,
        key=lambda item: (
            -WEIGHTS[item.severity],
            -reach[item.rule_id],
            item.path,
            item.line,
            item.rule_id,
        ),
    )
    return [Pin(number, item, CHECKS[item.rule_id]) for number, item in enumerate(ordered, 1)]


def summary_line(pins: list[Pin], *, graded: bool) -> str:
    if not pins:
        return "No breakpoints found in the scanned model path." if graded else ""
    if not graded:
        return "A possible credential in the source may be usable by someone with access."
    triggers = list(dict.fromkeys(pin.check.trigger for pin in pins))[:3]
    conditions = (
        f"{', '.join(triggers[:-1])}, or {triggers[-1]}" if len(triggers) > 2 else " or ".join(triggers)
    )
    return f"Your app could break when {conditions}."


def ranked_groups(report: Report) -> list[list[Pin]]:
    """Keep one audit per check and retain every affected site in that audit."""
    groups: dict[str, list[Pin]] = {}
    for pin in ranked_pins(report):
        groups.setdefault(pin.finding.rule_id, []).append(pin)
    return [
        [replace(pin, number=number) for pin in sites] for number, sites in enumerate(groups.values(), 1)
    ]
