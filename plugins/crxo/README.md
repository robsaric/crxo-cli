# CRXO plugin for Claude Code

Adds the `crxo` skill (`/crxo:crxo`). It runs CRXO's 26 deterministic AI security checks on your repository with `npx @crxo/cli@0.4.4` and helps you fix what fails: model pinning, data retention, MCP servers, agent tools, secrets and webhooks. No login and no LLM tokens.

## Install

```bash
claude plugin marketplace add robsaric/crxo-cli
claude plugin install crxo@crxo
```

## What runs, what is sent, and when

- The plugin is one skill. It has no hooks, MCP servers or background processes.
- The first `npx @crxo/cli@0.4.4` downloads that exact version from the npm registry.
- `audit`, `init` and `diff` run on your machine and upload nothing.
- `npx @crxo/cli@0.4.4 preview` runs only when you ask for a score link. It sends the sanitized manifest (the format of `.crxo/ai-trust.json`, which you can read first) to crxo.com and returns an unlisted link that lasts 48 hours. Source code, `.env` values, secrets and Git diffs never leave your machine.
- Telemetry is off unless you pass `--telemetry` or set `CRXO_ANONYMOUS_TELEMETRY=1`. Then `audit` sends crxo.com the CLI version, the language ecosystem, the score, the number of passed checks and the IDs and severities of failed checks. `DO_NOT_TRACK=1` or `CRXO_TELEMETRY=0` stops it even then.

Privacy policy: https://crxo.com/privacy. Source and license (MIT): https://github.com/robsaric/crxo-cli
