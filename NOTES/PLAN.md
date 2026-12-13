# ProdCheck v0.1 build plan

Reviewed on 2026-12-12. Use Python AST and a conservative TS/JS lexical
scanner. Keep the repository scan, grading, rendering, patches and MCP tools
deterministic. Optional model explanations receive a small allowlisted
projection of the findings. No source lines or filenames go to the model CLI.

| GitHub source | License checked | Reuse decision |
| --- | --- | --- |
| [Inboxbird LICENSE](https://github.com/selflyx/inboxbird/blob/main/LICENSE) | MIT, Copyright (c) 2026 Selflyx | Adapt the stdin, isolated working directory, credential removal and throttle pattern in [agent_runner.py](https://github.com/selflyx/inboxbird/blob/main/src/inboxbird/agent_runner.py). Use the stdio integration as a reference and write fresh CLI and MCP tools. |
| [Promptfoo LICENSE](https://github.com/promptfoo/promptfoo/blob/main/LICENSE) | MIT, Copyright (c) Promptfoo 2025 | Adapt the [simple config](https://github.com/promptfoo/promptfoo/blob/main/examples/simple-cli/promptfooconfig.yaml) into an original offline starter using echo and a local assertion. |
| [Bandit LICENSE](https://github.com/PyCQA/bandit/blob/main/LICENSE) | Apache-2.0 | Adapt the exact built-in exec call check from [bandit/plugins/exec.py](https://github.com/PyCQA/bandit/blob/main/bandit/plugins/exec.py). Require model-output provenance before raising PC007. |
| [LLM Security Scanner LICENSE](https://github.com/masahiroid/LLM-Security-Scanner/blob/main/LICENSE) | Apache-2.0 | Useful comparison for static output-handling rules. Implement independent source/sink checks to avoid another parser or runtime dependency. |
| [LLM Guard LICENSE](https://github.com/protectai/llm-guard/blob/main/LICENSE) | MIT | Interaction-time guard implementation. The static scanner has no runtime guard dependency. |
| [AI-CodeGuard LICENSE](https://github.com/longyuanai/AI-CodeGuard/blob/main/LICENSE) | MIT | Comparison for source/sink and SARIF coverage. Its second-stage model check is outside the deterministic scan. |
| [Microsoft SARIF Python OM LICENSE](https://github.com/microsoft/sarif-python-om/blob/main/LICENSE) | MIT | Consult the result object layout. Serialize the small supported shape with the standard library. |
| [OASIS SARIF spec LICENSE.md](https://github.com/oasis-tcs/sarif-spec/blob/main/LICENSE.md) and [SchemaStore LICENSE](https://github.com/SchemaStore/schemastore/blob/master/LICENSE) | OASIS TC terms / Apache-2.0 | Use the upstream schema as an external validation oracle. Bundle no upstream schema or spec text. Follow GitHub's documented SARIF subset. |
| [OWASP LLM Top 10](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/README.md) | CC BY-SA 4.0 stated in README | Reference the published 2026 identifiers only. Author ProdCheck-specific mappings and fixes. |
| [unslop LICENSE](https://github.com/heydamir/unslop/blob/main/LICENSE) | CC BY 4.0 | Credit the visual design idea. |
| [Official MCP Python SDK LICENSE](https://github.com/modelcontextprotocol/python-sdk/blob/main/LICENSE) | MIT | Use the published SDK's FastMCP interface as a dependency. |

Create four score categories and implement each PC001–PC015 rule with static
fix guidance. Apply PC001–PC003 edits only at unambiguous SDK call sites.
Generate the 60-second demo from invented sample source and package it with
the proper wheel data. Verify both scanner inputs, all output formats, safe
patches, CLI exits, MCP over stdio, and the clean install before zipping.

Reference specifications: [OWASP LLM Top 10 2026](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026),
[GitHub SARIF](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support),
[Promptfoo Echo provider](https://www.promptfoo.dev/docs/providers/echo/).
