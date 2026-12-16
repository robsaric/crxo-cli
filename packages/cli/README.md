# CRXO CLI

[![CRXO AI Trust Score (live badge on crxo.com)](https://crxo.com/trust/crxo/badge.svg)](https://crxo.com/trust/crxo)

**Is your AI code secure? Find out in one command.**

Your coding agent wired in models, keys, prompts and MCP servers. CRXO runs 26 deterministic checks on your machine in seconds, gives you a score and what to fix first, and can check every pull request after that.

`MIT` | `Node >=20` | `TypeScript, JavaScript, Python, Rust` | `Zero upload` | `Zero LLM tokens`

```sh
npx @crxo/cli
```

```text
AI Trust Score  72/100
Configuration Verified at Commit a1b2c3d on 2026-12-08
AI providers    OpenAI, Anthropic
MCP servers     1
Checks          26 run, 1 blocking, 2 warnings
Fix first:
  CRXO-007  Pin MCP npx packages to an exact version instead of floating latest.
  CRXO-003  Set store: false on OpenAI client requests to disable default server retention.
Full report: AI-TRUST.md | All findings: npx @crxo/cli audit
[p] Get your score link  [c] Check every pull request  Enter to finish
```

**Next:** check every pull request with `npx @crxo/cli init --ci --advisory`, or let your coding agent run it with `npx @crxo/cli install`.

> **Package name:** Keep the `@` (`@crxo/cli`). The npm package named `crxo` is not ours.
> Writes `AI-TRUST.md` and `.crxo/ai-trust.json` (`audit --no-write` inspects without writing). Repos with no detected AI SDK, model, or MCP server print `Score unavailable`.

## What it checks

| Area | Verified in code (`CRXO-001` to `CRXO-026`, mapped to CSA AI-CAIQ v1.1 & Scorecard 2027) |
| :--- | :--- |
| **Models & data** (`001..005`, `012..014`, `020`) | AI SDK inventory, pinned model IDs, `store: false`, prompt logging, shadow tracers, vector stores, residency, disposal |
| **Agents & MCP** (`006..010`, `022`, `024..026`) | `.mcp.json` inventory, pinned `npx`/`uvx` versions, wildcard tool approvals, config secrets, `.agentignore`, telemetry, kill switch, skill files |
| **App guardrails** (`011`, `015..019`, `021`, `023`) | `.gitignore` `.env*`, SQL RLS, webhook signatures, AI route rate limits, tool-call tenant authz, unsafe LLM output sinks, lockfiles, `security.txt` |

**CRXO beside your scanners:** Keep Snyk, CodeQL and Claude Security for classic bugs. CRXO checks the AI setup: models, keys, prompts and MCP tools. Ingest scanner counts with `--with-sarif <file>`, `--with-snyk <agent-scan.json>`, or `--with-promptfoo <file>`, and send CRXO findings back with `--sarif-out <file>`.

## Share your score

```sh
npx @crxo/cli preview
```

Uploads only the sanitized CycloneDX 1.7 manifest (never source code), saves a private claim file in `~/.crxo/claims`, and opens an unlisted 48-hour score link (pass `--no-open` to skip the browser; exits `1` if no AI is detected). When a customer or investor asks "is it secure?", send one link. Want it permanent? The AI Trust Badge gives you a live report and README badge. Publish at `crxo.com/trust/<you>` ([example report](https://crxo.com/trust/caretrics)).

## Check every pull request

```sh
npx @crxo/cli init --ci --advisory
```

Adds three files (`.github/workflows/crxo-review.yml`, `.agentignore`, `crxo.config.json`) without overwriting existing ones. On each pull request it posts what changed in your AI setup in the **GitHub Actions job summary**. It never blocks a merge (`gate: report`), uploads nothing, and needs no secret. To enforce in CI with SARIF upload, run `npx @crxo/cli init --ci`.

<details><summary>Paste into an existing workflow & gate modes</summary>

```yaml
- uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
  with:
    fetch-depth: 0
    persist-credentials: false
- uses: robsaric/crxo-cli@37edda867c877f520d4e06491d8e5850b6e5f394
  with:
    expected: ${{ github.sha }}
    gate: report
```

| `gate` | Stops the job when |
| :--- | :--- |
| `report` (default) | never, except on a scan error (exit `2`) |
| `new-blockers` | a rule starts blocking |
| `blockers` | any blocker exists |
| `changes` | anything tracked changed |

Every gate except `report` stops when no AI is detected; `new-blockers` and `changes` also stop when there is no baseline commit to compare. For a release check, pass the last deployed commit SHA as `base`.
</details>

## For AI coding agents

Run CRXO when adding an AI SDK, model, MCP server, agent tool, or prompt logger, or before a security review. Named `@crxo/cli` commands never prompt:

```sh
# Deterministic audit as CycloneDX 1.7 JSON (exit 0 = no blockers, 1 = blocker)
npx @crxo/cli audit --json
# Export SARIF 2.1.0 for GitHub Code Scanning or Claude Security (exit 0 / 1)
npx @crxo/cli audit --sarif-out .crxo/crxo.sarif
# Diff AI posture between commits (exit 0 under default --gate report; pass --gate blockers to fail)
npx @crxo/cli review --base <40-char-sha> --json
# Add advisory PR workflow, .agentignore, and crxo.config.json (exit 0 on write/skip)
npx @crxo/cli init --ci --advisory --json
# Pre-score the 33-control AI Security Scorecard 2027 (exit 0 / 1)
npx @crxo/cli audit --scorecard-2027
# Install the /crxo agent skill (external skills CLI)
npx skills add robsaric/crxo-cli
# Or as a Claude Code plugin
claude plugin marketplace add robsaric/crxo-cli && claude plugin install crxo@crxo
```

<details><summary>Upgrading from 0.3</summary>

- Zero-data-retention and training opt-out flags declared in `crxo.config.json` no longer count as verified. Your score can move.
- If you gate on `diff --fail-on-drift` with a committed `.crxo/ai-trust.json`, run `npx @crxo/cli audit` once and commit the new file. That pull request shows drift one last time.
- `preview` stores its claim file in `~/.crxo/claims`, not in your repo.
</details>

## Links & license

[Why CRXO](https://crxo.com/why) | [Live report](https://crxo.com/trust/caretrics) | [All 26 rules](https://crxo.com/cli) | [Buyer MCP](https://crxo.com/mcp) | [Scorecard 2027](https://crxo.com/scorecard-2027) | [Agent guide (`llms.txt`)](https://crxo.com/llms.txt) | [MIT License](./LICENSE)

Operated by Togetheren Inc. d/b/a CRXO (Ottawa, ON, Canada). Co-founded by Rob Saric and Raj Thukral (Certified CISO).
