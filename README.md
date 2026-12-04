# crxo (`npx @crxo/cli`)

**Continuous Risk & eXecution Oversight for AI codebases - turn your repository into deterministic enterprise buyer proof in under 5 seconds.**

Deterministic, zero-upload AI security and procurement verifier for TypeScript, Python, and Rust repositories. Generates OWASP CycloneDX 1.7 AI-BOMs, pre-scores the 33-control AI Security Scorecard 2027, exports OASIS SARIF 2.1.0, and catches model, Zero-Data-Retention (ZDR), and MCP drift in CI. Zero login, $0 LLM tokens, and zero source code uploaded.

---

## Why CRXO Exists

### 1. Software crossed from storage (`r/w`) into autonomous execution (`x`)
SOC 2, ISO 27001, and annual security spreadsheets were designed for read/write software that stored records and sat still. Modern AI applications swap foundation models, update system prompts, connect remote `.mcp.json` servers, and grant agents permission to query customer databases on Tuesday afternoon - invalidating last quarter's static compliance answers by Tuesday night.

### 2. Closing the Code-to-Contract Divide
Security questionnaires are a broken human workaround for missing machine verification. CRXO replaces manual back-and-forth with commit-verified machine proof (`ai-trust.json` + `/mcp`) that AI agents verify in milliseconds, and exports straight to legacy buyer spreadsheets whenever procurement still asks for Excel.

Enterprise security teams no longer ask *"Do you use AI?"* They ask: *"Prove in code that our data never trains models, show which tools your agents can invoke, and show who tested those boundaries."* Today, teams face two broken choices:
- **Guess `"Yes"` in 120-row buyer spreadsheets**, creating legal breach exposure when a stateful API call, unredacted logger, or unpinned router silently retains customer prompts despite what legal signed in the DPA.
- **Surrender private GitHub repositories or route live customer prompts** through an invasive third-party SaaS crawler or runtime proxy.

CRXO verifies what your repository actually configures at a specific Git commit (`Observed in code`) while keeping HR, legal, and organizational controls explicitly separated (`Declared policy` / `Needs input`) rather than fabricating compliance prose.

### 3. Zero-Upload & Open-Standard by Design (Proof Leaves, Source Code Stays)
Verification runs where the code lives (your laptop or CI runner) and outputs open schemas rather than proprietary vendor formats:
- **Zero source-code upload**: Raw source files, `.env` secrets, private keys, and Git diffs never leave your machine or require third-party GitHub OAuth read tokens.
- **Open standards over vendor lock-in**: Every scan writes standard `.crxo/ai-trust.json` (OWASP CycloneDX 1.7), `AI-TRUST.md`, optional `.crxo/crxo.sarif` (OASIS SARIF 2.1.0), CSV/Markdown scorecards, and offline-verifiable Ed25519 commit receipts (`crxo receipt verify`).

---

## How CRXO Differs From Snyk, CodeQL, and Claude Security

**Short answer:** Snyk, CodeQL, and Claude Security help your engineers find and patch code bugs inside PRs. CRXO sits **on top of** them in CI/CD (`--with-snyk`, `--with-sarif`, `--with-promptfoo`) to turn every commit into external buyer proof and an AI agent trust seal without uploading source code.

| Dimension | Snyk / CodeQL / Claude Security | CRXO (`npx @crxo/cli`) |
| :--- | :--- | :--- |
| **Primary Job** | Find dependency CVEs and patch code vulnerabilities inside PRs for **your engineers**. | Sit **on top of** internal scanners in CI/CD to publish commit-scoped **external buyer proof** and a machine-readable **AI agent trust seal**. |
| **What It Audits** | General application CVEs, SAST findings, and PR code diffs. | `26` deterministic AI execution & procurement controls (`CRXO-001..026`): model pinning, ZDR/training opt-out flags, MCP transport allowlists, agent kill switches, RLS, and `SKILL.md` ToxicSkills context-poisoning (`CRXO-026`). |
| **Code Privacy & Lock-In** | Often requires cloud repository connections, org tokens, or proprietary dashboards. | **100% local scan (`<5s`, `$0`, zero source or `.env` upload).** MIT open source with open OWASP CycloneDX 1.7 and OASIS SARIF 2.1.0 outputs. |
| **Public vs. NDA Safety** | Internal developer alerts only; not packaged for external procurement. | Public Trust Reports (`crxo.com/trust/<org>`) and `/mcp` expose only the verified commit score and declared subprocessors (zero attack vectors leaked); detailed file/line citations stay behind NDA. |

CRXO also pairs cleanly alongside corporate GRC tools (SOC 2 Type II, ISO 27001, Vanta, Drata), which verify how your company is run (`r/w` HR and IT policies), while CRXO verifies how your AI actually executes at commit `<sha>` (`x`).

---

## Quickstart

```bash
# 1. Run 26 deterministic AI procurement & execution checks locally (<5s, $0 tokens)
npx @crxo/cli audit

# 2. Pre-score the 33-control AI Security Scorecard 2027 (.csv, .md, or .json)
npx @crxo/cli audit --scorecard-2027 --scorecard-out scorecard-2027.csv

# 3. Scaffold .agentignore, crxo.config.json, and GitHub Actions SARIF CI in one command
npx @crxo/cli init --ci

# 4. Export OASIS SARIF 2.1.0 for Anthropic Claude Security or GitHub Code Scanning
npx @crxo/cli audit --sarif-out .crxo/crxo.sarif

# 5. Roll sanitized external SARIF counts (Claude Security / CodeQL / Snyk) into buyer proof
npx @crxo/cli audit --with-sarif ./security-review.sarif

# 6. Fail CI if a pull request introduces unapproved AI models, subprocessors, or MCP tools
npx @crxo/cli diff --fail-on-drift

# 7. Generate a 48-hour shareable AI Trust Report preview + 15-row free CSV/XLSX mapper
npx @crxo/cli preview

# Optional: install /crxo guardrails for Claude Code, Google Antigravity, Cursor, and Codex
npx @crxo/cli install
```

---

## For AI Coding Agents: When to Run `@crxo/cli`

Invoke `@crxo/cli` non-interactively (zero login, `<5s`, deterministic exit code `0` = pass / `1` = blocker found) whenever a repository adds an AI SDK, LLM model, MCP server, agent tool handler, prompt logger, or prepares for an enterprise security review:

- **Machine-readable CycloneDX 1.7 JSON**: `npx @crxo/cli audit --json`
- **33-control AI Security Scorecard 2027**: `npx @crxo/cli audit --scorecard-2027`
- **One-shot CI + `.agentignore` + config setup**: `npx @crxo/cli init --ci --json`
- **SARIF 2.1.0 export for automated PR remediation**: `npx @crxo/cli audit --sarif-out .crxo/crxo.sarif`
- **Install standalone Agent Skill**: `npx skills add robsaric/crxo-cli`

---

## GitHub Actions CI/CD (Generated by `npx @crxo/cli init --ci`)

```yaml
name: CRXO AI Execution & Procurement Verification
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  crxo-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - run: npx --yes @crxo/cli@latest audit --sarif-out .crxo/crxo.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: .crxo/crxo.sarif
```

---

## What `crxo` Verifies (`CRXO-001` to `CRXO-026` + Scorecard 2027)

1. **Models, Retention & Output Safety**: TypeScript, Python (`FastAPI`, `LiteLLM`, `LangChain`), and Rust (`Axum`, `Actix`, `Rig`, `async-openai`, `rmcp`) SDK inventory (`CRXO-001`), immutable model version pins (`CRXO-002`), Zero-Data-Retention (`store: false` / ZDR) (`CRXO-003`), commercial API training opt-outs (`CRXO-004`), cloud region pins (`CRXO-005`), and structured LLM output / unsafe sink guards (`CRXO-021`).
2. **Agent, MCP & Skill Guardrails**: `.mcp.json` / `.cursor/mcp.json` / `.claude/settings.json` / `.zed/settings.json` inventory (`CRXO-006`), pinned `npx`/`uvx` semver versions (`CRXO-007`), remote `SEP-2640` MCP domain allowlists (`CRXO-022`), blocks on `allowedTools: ["*"]` and `autoApprove` (`CRXO-008`), secret-free agent configs (`CRXO-009`), `.agentignore` boundaries (`CRXO-010`), OpenTelemetry/SIEM agent action logging (`CRXO-024`), rogue-agent kill switches (`CRXO-025`), and `SKILL.md` / `CLAUDE.md` ToxicSkills context-poisoning audits (`CRXO-026`).
3. **Subprocessors & Data Disposal**: Unredacted prompt log checks (`CRXO-012`), vector DB/RAG disclosure (`Pinecone`, `Qdrant`, `Weaviate`, `pgvector`) (`CRXO-013`), shadow LLM tracing detection (`LangSmith`, `Langfuse`, `Helicone`) (`CRXO-014`), and tenant `ON DELETE CASCADE` / TTL policies (`CRXO-020`).
4. **Tenant & Tool Isolation**: `.gitignore` secret hygiene (`CRXO-011`), PostgreSQL Row Level Security (`CRXO-015`), AI tool-call session/tenant authorization (`CRXO-023`), cryptographic webhook signature verification (`CRXO-016`), AI endpoint rate/spending caps (`CRXO-017`), deterministic lockfiles (`CRXO-018`), and `security.txt` / `ai-trust.json` endpoints (`CRXO-019`).

---

## Links & Specifications

- **Why CRXO (Ten-Year Thesis)**: https://crxo.com/why
- **26-Rule CLI Specification**: https://crxo.com/cli
- **Read-Only Buyer Verification MCP Server**: https://crxo.com/mcp
- **AI Security Scorecard 2027 (33 Controls)**: https://crxo.com/scorecard-2027
- **Live Reference AI Trust Report**: https://crxo.com/trust/caretrics
- **CRXO Self-Attested Report**: https://crxo.com/trust/crxo
- **Machine-Readable Agent Guide**: https://crxo.com/llms.txt

Operated by Togetheren Inc. d/b/a CRXO (Ottawa, ON, Canada). Co-founded by Rob Saric and Raj Thukral (Certified CISO).

## License

MIT
