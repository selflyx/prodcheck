# ProdCheck build notes

The v0.4 report is a self-contained HTML file. The scanner, scoring, rule IDs, and structured outputs carry forward from capped v0.3. Repeated sites appear under one audit row in HTML, while the underlying findings remain separate in JSON and SARIF.

The wheel includes the offline sample source, CLI, and MCP server. The release also includes the agent skill, composite action, pre-commit hook, and CI workflow. [NOTICE](../NOTICE) records upstream attributions. [PLAN](PLAN.md) records the original source review.

[Comparison and verification](compare.md) covers the v0.4 browser review. Historical benchmark evidence is retained with v0.3.
