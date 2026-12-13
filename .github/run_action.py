"""Run a local scan and make SARIF locations relative to the GitHub checkout."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

from prodcheck.models import safe_text
from prodcheck.share import BADGE_NAME


def main() -> None:
    checkout = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    supplied = checkout / os.environ["PRODCHECK_SCAN_PATH"]
    target = supplied.resolve()
    if not target.is_relative_to(checkout) or supplied.is_symlink():
        sys.exit("ProdCheck scan path must be inside the checkout.")
    root = target.parent if target.is_file() else target
    prefix = root.relative_to(checkout).as_posix()
    scratch = Path(tempfile.mkdtemp(prefix="prodcheck-", dir=os.environ["RUNNER_TEMP"]))
    output = scratch / "prodcheck.sarif"
    badge = os.environ.get("PRODCHECK_BADGE") == "true"
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "prodcheck.cli",
            "scan",
            "--format",
            "sarif",
            "--fail-under",
            os.environ["PRODCHECK_FAIL_UNDER"],
            "--output",
            str(output),
            *(["--badge"] if badge else []),
            "--",
            str(target),
        ],
        cwd=checkout,
        check=False,
    )
    if output.is_file():
        payload = json.loads(output.read_text(encoding="utf-8"))
        if prefix != ".":
            for scan in payload["runs"]:
                for result in scan["results"]:
                    for location in result["locations"]:
                        artifact = location["physicalLocation"]["artifactLocation"]
                        artifact["uri"] = quote(safe_text(prefix), safe="/") + "/" + artifact["uri"]
            output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as handle:
            handle.write(f"sarif-file={output.as_posix()}\n")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as handle:
        if badge and run.returncode in {0, 1} and (checkout / BADGE_NAME).is_file():
            handle.write(f"badge-file={BADGE_NAME}\n")
        handle.write(f"exit-code={run.returncode}\n")


if __name__ == "__main__":
    main()
