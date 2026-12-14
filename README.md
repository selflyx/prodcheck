# ProdCheck

**Is your AI app ready for production? One command gives it a report card.**

![prodcheck scans an AI app: five score gauges, where it breaks, and the first fixes](https://raw.githubusercontent.com/selflyx/prodcheck/main/docs/demo.gif)

![ProdCheck demo showing five score gauges, the breakpoint map, and the first three fixes](https://raw.githubusercontent.com/selflyx/prodcheck/main/docs/screenshot.png)

[Dark desktop](https://raw.githubusercontent.com/selflyx/prodcheck/main/docs/screenshot-dark.png) · [Light phone](https://raw.githubusercontent.com/selflyx/prodcheck/main/docs/screenshot-phone.png) · [Dark phone](https://raw.githubusercontent.com/selflyx/prodcheck/main/docs/screenshot-phone-dark.png)

## What you get

- **Score gauges** for overall readiness, Reliability, Security, Cost, and Quality.
- **Fix these first**, ranked by severity and how many distinct locations each check affects.
- **One-line audits** that expand to show the affected source and before-and-after fixes. Repeated instances of the same check share one audit row.
- **A breakpoint map** with numbered links along the request path.
- **A README badge and SARIF** for pull requests and code scanning. Export two PNG share cards with the scores and top fixes with `--card`.

## 60-second quick start

From this checkout, with Python 3.11 or newer:

```sh
python -m pip install .
prodcheck . --format html
```

Open `prodcheck-report.html` in your browser. Run `prodcheck demo` to try the same report on the bundled app.

```sh
prodcheck . --format html --badge --card
prodcheck . --format sarif --output prodcheck.sarif
```

Badge and share cards are written to the current directory. The cards are `card.png` (1200 × 630) and `card-square.png` (1080 × 1080).

## GitHub Action and badge

`prodcheck . --badge` refreshes `prodcheck-badge.svg` and prints Markdown for your README:

```md
[![ProdCheck score](prodcheck-badge.svg)](https://github.com/selflyx/prodcheck)
```

Use the action in your workflow. Pin a published commit for a reproducible install. Use `./` when testing the action in this checkout.

```yaml
steps:
  - uses: actions/checkout@v6
  - uses: selflyx/prodcheck@main
    id: prodcheck
    with:
      fail-under: "70"
      badge: "true"
      upload-sarif: "false"
  - uses: actions/upload-artifact@v4
    if: always() && steps.prodcheck.outputs.badge-file != ''
    with:
      name: prodcheck-badge
      path: ${{ steps.prodcheck.outputs.badge-file }}
```

The action refreshes the badge in the checkout. Commit the updated SVG if you want the README to reflect that run. The action also exposes `sarif-file`. For GitHub code scanning, enable `upload-sarif` and grant the job `security-events: write`. Use the included pre-commit hook for a local check.

## Use it inside Claude Code / Codex

Run `prodcheck mcp --root /path/to/your/app` as a read-only stdio server and install the included [skill](https://github.com/selflyx/prodcheck/blob/main/skill/SKILL.md) in your agent's skills directory. Then ask **“check my AI app for production issues.”**

```sh
prodcheck . --explain --provider claude
prodcheck . --explain --provider codex
```

The scan runs on your machine. The optional fix plan uses your own signed-in CLI and plan. It sends only check metadata and finding counts through stdin from an isolated directory, with API key environment variables excluded. HTML scans print the explanation in the terminal.

## Why not just ask Claude?

- The same source and settings produce the same score each time.
- Run it on every PR in CI without spending model tokens.
- Track changes with a README badge and saved JSON or SARIF reports.
- ProdCheck reads every in-scope supported file locally without using your plan.

## How the score works

Each category starts at 100. High, Medium, and Low findings subtract 10, 5, and 2 points per affected location, down to 0. A High finding caps its category at 49. A Medium finding caps its category at 89. The lower cap wins.

The overall score is the average of the four category scores, rounded to the nearest whole number with halves rounded up. Any High finding caps it at 69. A graded scan with no findings scores 100. Red covers 0–49, orange 50–89, and green 90–100. Grades A, B, C, and D start at 90, 80, 70, and 60. Lower scores get F.

## The 15 checks

| Check | What to look for |
| --- | --- |
| PC001 | Give model requests a time limit. |
| PC002 | Retry temporary model errors within the request deadline. |
| PC003 | Limit how much the model writes. |
| PC004 | Handle replies the app cannot read. |
| PC005 | Check model inputs before passing them to tools. |
| PC006 | Keep user text out of model instructions. |
| PC007 | Keep model replies out of executable commands. |
| PC008 | Keep credentials out of source files. |
| PC009 | Give the agent a stopping point. |
| PC010 | Handle errors when replies are sent in pieces. |
| PC011 | Test model replies on real app cases. |
| PC012 | Record model request timing and errors. |
| PC013 | Limit how often users can call the model. |
| PC014 | Use a fixed model version and have a backup. |
| PC015 | Limit the reference text sent to the model. |

## Known limits

ProdCheck reads Python and JavaScript/TypeScript source. It can miss dynamic calls, wrappers, shared controls, or deployment settings. It does not check provider availability or whether an API is still supported. “Passed checks” lists positive evidence. “Not applicable” lists checks whose prerequisites were absent from the detected code. With no detected model calls, the HTML page stays ungraded and shows a coverage message. CLI, JSON, and SARIF still report independent credential findings and scan warnings.

Tests, fixtures, examples, and docs are excluded by default. Use `--include-tests` or `--include-examples` to scan them. The scanner skips symlinks and files above 512 KiB. Review filenames and code previews before sharing a report. Preview supported source edits with `prodcheck fix . --rule PC001` and add `--write` to apply them.

## Credits

See [NOTICE](https://github.com/selflyx/prodcheck/blob/main/NOTICE) for upstream attribution, licenses, and standards.

Built and maintained by [Selflyx](https://selflyx.com). We build, deploy and maintain AI systems in production.
