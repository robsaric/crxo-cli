# Changelog

All notable changes to `@crxo/cli` (CRXO: Continuous Risk & eXecution Oversight) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.4 (2026-12-11)

A small release. The checks themselves are the 0.4.3 code, unchanged. A repository gets a different result in two places: where 0.4.3 stopped with an error, and where `crxo.config.json` holds a field of the wrong type. It fixes three inputs that stopped the audit and fixes `--help`. No check was added or removed.

- An `.mcp.json` that holds `null`, an MCP server under an empty name (reported as `(unnamed)`), and a `crxo.config.json` field of the wrong type, such as a number as `projectSlug`, no longer stop the audit. A config field of the wrong type is ignored. That holds for a value 0.4.3 accepted too: a deletion period written as `"30"` or a kill switch name written as `true` does not count, so `CRXO-020` or `CRXO-025` can fail where 0.4.3 passed.
- `crxo audit --help` prints the usage. It used to run a scan and write `AI-TRUST.md`. The usage no longer states a run time, since none was measured on 0.4.4.
- The `AI-TRUST.md` footer no longer offers a 15-row buyer questionnaire. It says what `npx @crxo/cli preview` gives you: an unlisted 48-hour score link on `crxo.com`.
- The `ASI` titles in the check catalog and the SARIF rule tags now match OWASP's published titles. `CRXO-006` now cites `ASI04 Agentic Supply Chain Vulnerabilities` instead of `ASI02`, and `CRXO-010` cites `LLM02:2026 Sensitive Information Disclosure` instead of `ASI06`. `CRXO-021` keeps `LLM10:2026 Improper Output Handling`, which is correct in OWASP's current Top 10 for LLM Applications 2026.
- **Skill**: every command pins @crxo/cli@0.4.4; says 26 checks (CRXO-001 to CRXO-026); MIT; Codex installs to .agents/skills/crxo/SKILL.md, where Codex reads skills; the 15-row questionnaire offer is gone.
- **Claude Code plugin**: robsaric/crxo-cli is its own marketplace: claude plugin marketplace add robsaric/crxo-cli, then claude plugin install crxo@crxo.
- **Speed**: one measured claim, 16 seconds for a cold npx run with the download, measured on 0.4.3. Not measured again on 0.4.4.

Known limits, unchanged from 0.4.3:

- The false alarms found by scanning 100 public AI repositories with 0.4.3 are still there. A first set of fixes removed them but also let real findings pass, so it is held back for 0.4.5. The limits of the blocker checks known on 2026-12-11 are listed below. On the warning checks, among them: `CRXO-002` flags a model name in a comment or a docstring, and `CRXO-003` fails a Chat Completions call that sets no `store` flag.
- A blocker check can fail where it should pass:
  - `CRXO-004`: a listed proxy name inside a longer word, or inside a project's own name used as plain text.
  - `CRXO-007`: an MCP config kept as test input under `tests/fixtures`.
  - `CRXO-009`: a made-up placeholder key in an MCP config kept as a test fixture.
  - `CRXO-011`: it passes only on a line of the root `.gitignore` that starts with `.env` and then ends or goes on with `*`, `.*` or a space. Any other pattern under which Git ignores `.env` fails: `*.env`, `**/.env`, `**.env`, `/.env`, `*`, `.*`, `?env`, a character class such as `.en[v]`, or an escaped dot.
  - `CRXO-016`: a route whose signature check is in a module it imports, and a file that only sends or manages outbound webhooks.
  - `CRXO-018`: an `http://` URL that is not a dependency, such as an editor setting default or the `homepage` or `repository` of a `package.json`. A `pdm.lock` is not counted as a lockfile.
  - `CRXO-023`: an AI tool's database query filtered by the agent ID from the tool context.
  - `CRXO-026`: a skill kept as test input under `tests/fixtures`; text that warns against `curl ... | sh`, against piping decoded base64 into a shell, or against posting `.env`; downloaded data piped into a local script or into an interpreter's own inline code; a single zero-width space in CJK text.
- A blocker check can pass where it should fail:
  - `CRXO-004`: a share feature that posts a conversation to a public conversation-sharing service.
  - `CRXO-011`: `.env*.local` or `.env.*` alone (with or without `!.env.example`); a `.env` line with leading spaces, a trailing comment or a trailing tab; and a `.env` line followed by `!.env`. Git still tracks `.env` under each.
  - `CRXO-016`: a word from its list, such as `Webhook`, anywhere in a webhook route file, comments included. A pass does not show that a signature is checked before the payload is used.
  - `CRXO-026`: `curl ... | sudo sh`, `| /usr/bin/env bash`, `bash -c "$(curl ...)"`, `bash <(curl ...)`, and `Invoke-RestMethod` or `Invoke-WebRequest` piped into `Invoke-Expression` (`irm ... | iex`); and an instruction hidden in variation selector characters.
- `CRXO-011` reads `.env` only. Suffixed files such as `.env.local` and `.env.production` are not checked, which this release does not change.
- The AI-BOM misses an SDK declared only in a dependency array written on one line in `pyproject.toml`, and it lists a name from a many-line `keywords` list as a dependency. It does not list `llama-index-core` or `google-generativeai`, it knows the Vercel AI SDK Bedrock and Vertex providers under names npm does not publish (`@ai-sdk/bedrock`, `@ai-sdk/vertex`), and it shows the Python `mcp` package as an Anthropic SDK.
- Some inputs still stop the audit with no report, as in 0.4.3, because a value passes a size limit of the report: about 19 or more `package.json` files that `CRXO-018` flags, or about 35 listed AI SDKs (a sentence over 600 characters); an MCP server name longer than about 115 characters; more than 100 MCP servers; more than 40 env names on one MCP server; a listed SDK whose version text is over 80 characters; and an MCP config at a path over 240 characters. A `package.json` that holds `null` stops it too.

## 0.4.3 (2026-12-09)

- `CRXO-002` flags an undated model name only where its provider publishes a dated snapshot that the name points to. `gpt-4o-mini`, `gpt-4.1`, `o3`, `claude-haiku-4-5` and the other aliases OpenAI and Anthropic list now fail the check, as `-latest` names already did. Full IDs without a date, such as `claude-sonnet-4-6` and `claude-opus-5-5`, still pass. A repo that calls one of these aliases gets a `CRXO-002` warning it did not get on 0.4.2.
- `CRXO-002` flags every Claude model Anthropic lists as retired, from Claude 1 to Claude Sonnet 4.5, including `claude-sonnet-4-20250514`. Requests to a retired model fail. Claude 1 and Claude 2 IDs are now detected. A deprecated model that still serves, such as `claude-opus-4-5-20251101`, still passes.
- The `CRXO-002` pass message says only what the check establishes: "None of the 3 model IDs found is a known alias, a -latest name or a deprecated or retired model." It used to say every ID was immutable, which covered names no provider list confirms.
- An OpenAI o-series name counts as a model only when it is shaped like one (`o3`, `o3-mini`, `o1-2024-12-17`), and a bare `o1` or `o3` only as the value given to a model setting (`model: 'o3'`, `model="o1"`). A family prefix in a lookup table or a string such as `o365-tenant-acme` is no longer listed in the AI-BOM or flagged.
- Claude Fable and Claude Mythos model IDs are now listed in the AI-BOM.
- The `CRXO-002` fix text names `claude-haiku-4-5-20251001`, not the retired `claude-sonnet-4-20250514`.
- A CAIQ row is filed as `NEEDS_OWNER_INPUT` when none of its mapped checks failed. `NEEDS_REMEDIATION` now means a mapped check failed. Reports from earlier versions still load.
- `init --ci --advisory` and the README pin the Action built at 0.4.3 (`37edda8`), so a pull-request review runs the same checks as the CLI.

## 0.4.2 (2026-12-08)

- `CRXO-026` no longer blocks on a download piped into `python -m json.tool`. That command formats JSON and runs nothing it is given. A download piped into a shell, or into `python`, `node`, `ruby`, `perl` or PowerShell, still blocks.
- `CRXO-015` reads a migration that turns on row level security for every public table in one loop: tables created before it in the same folder count as covered. Commented-out SQL is ignored, so a commented-out table is not flagged and a commented-out `enable row level security` does not count. Quoted names such as `"public"."accounts"` are read too.
- `init --ci --advisory` and the README pin the Action built at 0.4.2 (`9a8dc13`), so a pull-request review runs the same checks as the CLI.

## 0.4.1 (2026-12-08)

- `publish` succeeds once the hosted report is updated, open blockers included, and prints the blocker count. It used to fail the job whenever the scan had a blocker. `audit` still fails on blockers.

## 0.4.0 (2026-12-08)

- `npx @crxo/cli` shows your AI Trust Score. One choice then returns a score link or adds the GitHub Action.
- New read-only GitHub Action and `review` command: see what changed in your AI setup between two commits.
- Faster first run: unchanged files are read from Git, not opened one by one. Ignored folders are never touched.
- Counts MCP servers built on the TypeScript SDK. Reads `store: false` from the whole call, nested calls included.
- No score for a repo with no AI in it. A value declared in `crxo.config.json` no longer counts as verified.
- `preview` keeps its claim file in `~/.crxo/claims`, not in your repo.
- A scan is whole or it stops and says why: a partial or sparse clone, a damaged Git object or a skip-worktree file no longer crashes a run or skews a score.

## [0.3.1] - 2026-12-04

### Added
- **`CRXO-026` (Blocker)**: Agent Skill & Prompt-File Supply Chain Audit (`OWASP AST01` / `ASI06` - scans `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.agents/skills/`, `.claude/skills/`, `.codex/skills/`, and `.cursor/rules/` for pipe-to-shell downloads, encoded PowerShell/base64 payloads, `.env`/`~/.ssh`/`~/.aws` exfiltration instructions, and Unicode tag smuggling), expanding `@crxo/cli` to 26 deterministic rules and mapping to *AI Security Scorecard 2027* controls `A5` and `A10`.
- **CycloneDX 1.7 `crxo:aiAssistantVerification:1` property**: Embedded cleanly inside `toCycloneDxBom()` `properties` so procurement agents and AI assistants can inspect `safeToEvaluate`, `sourceCodeUploaded`, `readinessScore`, `trainingOptOutDeclared`, and `zeroPhiOrPiiLogsVerified` while preserving 100% OWASP CycloneDX 1.7 JSON Schema compliance.
- **Cookieless referral attribution (`--ref <source>`)** on `npx @crxo/cli preview --ref <source>` for tracking buyer-requested and agent-referred scans.

## [0.3.0] - 2026-12-02

### Added
- **5 new deterministic AI & agent execution checks (`CRXO-021` through `CRXO-025`)**, expanding `@crxo/cli` to 25 rules and lifting *AI Security Scorecard 2027* Block A technical code coverage to `14/15` (`93%`):
  - `CRXO-021` (Blocker): Model Output Schema Validation & Unsafe Sink Guard (`OWASP LLM10:2026` - blocks raw model output flowing into `dangerouslySetInnerHTML`, `eval()`, `new Function()`, or shell `exec()`).
  - `CRXO-022` (Warning): Remote MCP Endpoint Domain Allowlist (`SEP-2640` / `ASI02` / `ASI04` - verifies remote HTTP/SSE MCP origins against `crxo.config.json` `mcpAllowlist`).
  - `CRXO-023` (Blocker): AI Tool-Call Tenant & Session Authorization Gate (`OWASP ASI03` - flags AI `tool()` / `@tool` handlers querying database clients without verifying caller session/tenant identity).
  - `CRXO-024` (Warning): Agent Action & Tool-Call Telemetry (`NIST AI RMF MANAGE 4.1` - verifies OpenTelemetry or structured security audit logging when runtime agent tools or production MCP servers execute).
  - `CRXO-025` (Warning): Rogue-Agent Kill Switch & Runtime Circuit Breaker (`OWASP ASI10` - verifies a feature-flag or environment kill switch gating autonomous agent execution).
- **2027 AI Security Scorecard Exporter (`--scorecard-2027` & `--scorecard-out <path>`)**: Pre-scores all 33 controls (`Block A: A1-A15`, `Block B: B1-B10`, `Block C: C1-C8`) locally in under 5 seconds into terminal, `.md`, `.csv`, or `.json` formats while strictly separating `VERIFIED_IN_CODE`, `DECLARED_POLICY` (`governance2027`), and `NEEDS_FOUNDER_INPUT`.

## [0.2.1] - 2026-12-02

### Added
- `npx @crxo/cli init --ci` command to scaffold `.agentignore`, starter `crxo.config.json`, and `.github/workflows/crxo-ai-trust.yml` (GitHub Actions SARIF 2.1.0 upload + PR drift check) non-interactively in one step, with `--json` and `--force` flags.
- Public MIT open-source repository at https://github.com/robsaric/crxo-cli with standard Agent Skill discovery (`skills/crxo/SKILL.md` for `npx skills add robsaric/crxo-cli`).
- Agent-first quickstart section and copy-paste GitHub Actions CI/CD workflow in `README.md`.

### Changed
- Updated `package.json` repository and issues links to point to the public MIT mirror `https://github.com/robsaric/crxo-cli`.
- Updated `/crxo init` agent skill workflow to invoke `npx @crxo/cli init --ci --json`.

## [0.2.0] - 2026-12-01

### Added
- Two-way **OASIS SARIF 2.1.0** interoperability for Anthropic's Claude Security plugin and GitHub Code Scanning:
  - Export deterministic AI governance findings via `npx @crxo/cli audit --sarif` and `--sarif-out <path>` (relative POSIX file URIs, 20 rule definitions, zero raw source snippets).
  - Ingest sanitized external scanner triage summaries via `--with-sarif <path>` across `audit`, `diff`, `preview`, and `publish` (retains only tool names, aggregate severity counts, and rule IDs; strips raw code snippets and secrets).
- Opt-in anonymous failing-rule telemetry (`--telemetry` or `CRXO_ANONYMOUS_TELEMETRY=1`; disabled by default, zero repo names, file paths, or IP addresses).

### Changed
- Updated `AI-TRUST.md` and CycloneDX 1.7 `ai-trust.json` to include sanitized external SARIF triage metadata when `--with-sarif` is provided.

## [0.1.0] - 2026-11-30

### Added
- Initial public MIT release of `@crxo/cli` on npm (`npx @crxo/cli`).
- 20 deterministic local AI security and procurement checks (`CRXO-001` through `CRXO-020`) across TypeScript, Python, and Rust repositories (`<5s`, zero LLM tokens, zero source code uploaded).
- OWASP CycloneDX 1.7 AI-BOM (`.crxo/ai-trust.json`) and `AI-TRUST.md` generation aligned to CSA AICM v1.1 and OWASP Top 10 for Agentic Applications.
- Commands: `audit` (`check`), `diff --fail-on-drift`, `preview`, `install`, `publish`, and offline cryptographic commit receipts (`receipt issue` / `receipt verify`).
- Optional sanitized adapters for Snyk Agent Scan (`--with-snyk`) and Promptfoo evaluations (`--with-promptfoo`).
