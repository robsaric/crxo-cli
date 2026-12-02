# Repository Agent Guardrails (AGENTS.md)

Before adding any MCP server, external LLM SDK, vector database, or deploying to production, run `npx @crxo/cli audit` to verify secret isolation, MCP pinning, and update `AI-TRUST.md` and `.crxo/ai-trust.json`.

## Procurement & Trust Checks
- Zero source code is uploaded during `npx @crxo/cli audit`.
- Pin dated LLM model IDs instead of `-latest` aliases (`CRXO-002`).
- Enforce `store: false` and commercial training opt-out policies (`CRXO-003`, `CRXO-004`).
- Disclose any LLM observability SDK (`langfuse`, `langsmith`, `helicone`, `braintrust`) in `crxo.config.json` (`CRXO-014`).
- Maintain `.agentignore` blocking `.env*`, `*.pem`, `*.key`, and database dumps (`CRXO-010`).
