---
name: crxo
description: Run deterministic CRXO AI procurement and execution checks (CRXO-001 to CRXO-026), audit SKILL.md for ToxicSkills, pre-score the AI Security Scorecard 2027, export OWASP CycloneDX 1.7 AI-BOMs and OASIS SARIF 2.1.0, and wire GitHub Actions CI via npx @crxo/cli.
---

# CRXO AI Execution & Procurement Verification (/crxo)

Use this skill whenever the user adds an AI SDK, LLM model, MCP server, agent tool handler, prompt logger, or webhook route, or prepares a repository for an enterprise security review.

## Hard Privacy & Verification Rules
1. Never upload raw source code, `.env` secrets, private keys, or Git diffs to external servers.
2. Run `npx @crxo/cli audit --json` locally first (<5s, zero auth, zero LLM tokens, exit code `0` = pass, `1` = blocker found).
3. Only run `npx @crxo/cli preview` when the user explicitly wants an unlisted 48-hour hosted score preview (sends strictly the sanitized CycloneDX 1.7 manifest).

## Core Agent Workflows
- **Audit repository deterministically (26 checks including ToxicSkills)**: `npx @crxo/cli audit --json`
- **Pre-score the 33-control AI Security Scorecard 2027**: `npx @crxo/cli audit --scorecard-2027 --scorecard-out .crxo/scorecard-2027.csv`
- **Wire GitHub Actions release review + `.agentignore` + `crxo.config.json` in one shot**: `npx @crxo/cli init --ci --advisory --json`
- **Export SARIF 2.1.0 for Anthropic Claude Security or GitHub Code Scanning**: `npx @crxo/cli audit --sarif-out .crxo/crxo.sarif`
- **Ingest sanitized external SARIF / Snyk / Promptfoo counts**: `npx @crxo/cli audit --with-sarif ./security.sarif`
- **Fail CI on unapproved AI model, subprocessor, or MCP drift**: `npx @crxo/cli diff --fail-on-drift`

Docs & complete 26-rule matrix: https://crxo.com/cli
Read-only Buyer Verification MCP Server: https://crxo.com/mcp
AI Security Scorecard 2027 mapping: https://crxo.com/scorecard-2027
Machine-readable agent guide: https://crxo.com/llms.txt
