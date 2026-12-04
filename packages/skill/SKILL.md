---
name: crxo
description: Run local deterministic AI procurement readiness audits (CRXO-001 through CRXO-026), pre-score the AI Security Scorecard 2027, generate CycloneDX 1.7 ai-trust.json manifests and AI-TRUST.md reports, and verify MCP/ZDR/SKILL.md guardrails before pull requests.
---

# CRXO AI Procurement & Trust Skill (`/crxo`)

Use this skill whenever the user invokes `/crxo audit`, `/crxo init`, adds a new LLM SDK or MCP server, modifies webhook or database migration files, or prepares a repository for an enterprise buyer security review.

## Hard Privacy & Evidence Rules
1. Never upload raw source code, `.env` secrets, or git diffs to external servers.
2. Only run deterministic local checks (`npx @crxo/cli audit`) unless the user explicitly asks to publish an ephemeral preview (`npx @crxo/cli preview`) containing strictly the sanitized CycloneDX 1.7 `ai-trust.json` manifest.
3. Never fabricate SOC 2 Type II dates, penetration test reports, or ZDR agreements that are not present in code or `crxo.config.json`.

## Commands

### `/crxo audit`
1. Run `npx @crxo/cli audit --json` in the repository root.
2. Inspect all findings for `CRXO-001` through `CRXO-026` (and optionally run `npx @crxo/cli audit --scorecard-2027` to inspect all 33 AI Security Scorecard 2027 controls).
3. Prioritize fixing every `blocker` finding immediately:
   - `CRXO-004`: Commercial API only (no consumer proxies or prompt dumps).
   - `CRXO-007`: Pin exact versions on every `npx` or `uvx` MCP server (`CVE-2026-47751`).
   - `CRXO-008`: Remove `allowedTools: ["*"]`, `autoApprove`, and unreviewed pre-trust shell hooks (`CVE-2025-59536`).
   - `CRXO-009`: Remove hardcoded `sk-` / `Bearer` tokens from MCP and agent configs (`CVE-2026-21852`).
   - `CRXO-011`: Ensure `.gitignore` ignores `.env` and `.env.*`.
   - `CRXO-016`: Verify cryptographic signatures (`constructEvent`, Svix, or `timingSafeEqual`) on webhook routes.
   - `CRXO-018`: Commit a deterministic dependency lockfile with HTTPS URLs only.
   - `CRXO-021`: Validate LLM output schemas and never pipe model text into unsafe HTML, SQL, or shell sinks (`LLM10:2026`).
   - `CRXO-023`: Enforce session/tenant authz (`userId`, `orgId`, `tenantId`, or RLS) inside AI tool handlers touching records (`ASI03`).
   - `CRXO-026`: Remove pipe-to-shell downloads, secret exfiltration directives, and hidden zero-width Unicode smuggling from `SKILL.md`, `CLAUDE.md`, and `AGENTS.md` (`OWASP AST01`).
4. Re-run `npx @crxo/cli audit` until exit code is `0` and `AI-TRUST.md` + `.crxo/ai-trust.json` are fresh.

### `/crxo init`
1. Create `.agentignore` blocking `.env*`, `*.pem`, `*.key`, `.crxo/credentials.json`, and SQL dumps if missing.
2. Create `crxo.config.json` declaring data residency, LLM training opt-out, ZDR flags, and data disposal SLAs.
3. Run `npx @crxo/cli audit` to generate the initial `AI-TRUST.md` and `.crxo/ai-trust.json`.
4. Offer to run `npx @crxo/cli preview` to open a 48-hour AI Trust Passport and 15-row buyer questionnaire preview on `crxo.com`.
