# Hardened Agent Security & AI Procurement Guardrails (CLAUDE.md)

## Mandatory Pre-PR Verification Rule
Before adding any MCP server, external AI SDK, webhook handler, or deploying to production, run `npx @crxo/cli audit` to verify secret isolation, MCP version pinning, Zero-Data-Retention (ZDR) configuration, and update `ai-trust.json`.

## Non-Negotiable Security Rules
1. Never commit `.env`, `.env.local`, private keys (`*.pem`, `*.key`), or `.crxo/credentials.json`.
2. Pin every MCP server invoked via `npx` or `uvx` to an exact immutable `@x.y.z` version (`CRXO-007` / `CVE-2026-47751`).
3. Never set `allowedTools: ["*"]` or `autoApprove: true` in `.mcp.json` or `.claude/settings.json` (`CRXO-008` / `CVE-2025-59536`).
4. Never place literal API keys or `Bearer` tokens inside agent or MCP JSON/YAML configs (`CRXO-009` / `CVE-2026-21852`).
5. Pass `store: false` on OpenAI API requests and never log raw `prompt`, `messages`, or `completion` objects (`CRXO-003`, `CRXO-012`).
6. Verify cryptographic webhook signatures (`constructEvent` / `timingSafeEqual`) on every inbound webhook route (`CRXO-016` / `I&S-02`).
