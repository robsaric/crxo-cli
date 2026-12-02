# Changelog

All notable changes to `@crxo/cli` (CRXO: Continuous Risk & eXecution Oversight) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
