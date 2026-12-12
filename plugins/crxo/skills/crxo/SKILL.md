---
name: crxo
description: Run CRXO's 26 deterministic AI security checks on this repository (models, data retention, MCP servers, agent tools, secrets, webhooks) without uploading source code, then fix what fails. Use for /crxo audit, /crxo init, an AI Trust Score, or before a buyer's security review.
---

# CRXO (/crxo)

Use this skill when the user runs /crxo audit or /crxo init, asks for an AI Trust Score, adds an LLM SDK, model, MCP server, agent tool or webhook, or prepares a repository for a buyer's security review.

## Rules
1. Run everything locally. Do not upload source code, `.env` values, secrets or Git diffs.
2. Run `npx @crxo/cli@0.4.4 preview` only when the user asks for a score link. It returns an unlisted link that lasts 48 hours and sends the sanitized manifest (what `.crxo/ai-trust.json` holds), never source code.
3. Do not invent SOC 2 dates, penetration test reports or zero-data-retention agreements that are not in the code or `crxo.config.json`.

## /crxo audit
1. Run `npx @crxo/cli@0.4.4 audit --json` in the repository root. It runs 26 deterministic checks (CRXO-001 to CRXO-026) in 16 seconds, download included, with no login and no LLM tokens. Exit code 0 means no blocker; 1 means at least one.
2. Fix `blocker` findings first. Each finding names the file and what to change.
3. Run `npx @crxo/cli@0.4.4 audit` again until it exits 0. It refreshes `AI-TRUST.md` and `.crxo/ai-trust.json`.

## /crxo init
1. Run `npx @crxo/cli@0.4.4 init --ci --json`. It writes `.agentignore`, a starter `crxo.config.json` and a GitHub Actions workflow.
2. Run `npx @crxo/cli@0.4.4 audit --json` and summarize the AI Trust Score, the blockers and the AI providers found.

## Also
- SARIF 2.1.0 for GitHub Code Scanning or Claude Security: `npx @crxo/cli@0.4.4 audit --sarif-out .crxo/crxo.sarif`
- Fail CI when a model, subprocessor or MCP server changes: `npx @crxo/cli@0.4.4 diff --fail-on-drift`
- The 26 checks and the docs: https://crxo.com/cli
