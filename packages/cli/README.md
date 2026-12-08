# CRXO CLI (`@crxo/cli`)

**Score your AI codebase in 15 seconds.** One command, 26 checks, zero source code uploaded.

```sh
npx @crxo/cli
```

You get:

- **An AI Trust Score** (0-100) and a fix list, in your terminal.
- **`AI-TRUST.md`** and a CycloneDX 1.7 AI-BOM (`.crxo/ai-trust.json`) in your repo.
- **Exit code** `0` for no blockers, `1` for a blocker.

Works on TypeScript, Python and Rust. No account. No LLM tokens. MIT.

Keep the `@`. The npm package named `crxo` is not ours.

## Share your score

```sh
npx @crxo/cli preview
```

Returns an unlisted score link that lasts 48 hours. It sends the report, never your code. Anyone with the link can read it.

Want a permanent page and a README badge? Publish at `crxo.com/trust/<you>` for $6/mo per repo.

## Check every pull request

```sh
npx @crxo/cli init --ci --advisory
```

Adds three files: a workflow, `.agentignore` and `crxo.config.json`. Existing files are kept. On each pull request it shows what changed in your AI setup and which buyer answers to revisit. It never blocks a merge, uploads nothing and needs no secret.

Or paste the step into a workflow you already have:

```yaml
- uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
  with:
    fetch-depth: 0
    persist-credentials: false
- uses: robsaric/crxo-cli@f8d5927586071301b52b46cffee463d0d260abe5
  with:
    expected: ${{ github.sha }}
    gate: report
```

| `gate` | Stops the job when |
| :--- | :--- |
| `report` (default) | never, except on a scan error |
| `new-blockers` | a rule starts blocking |
| `blockers` | any blocker exists |
| `changes` | anything tracked changed |

Every gate except `report` also stops when there is no AI to scan or no commit to compare. For a release, pass the last deployed commit as `base`.

To enforce in CI with SARIF upload, run `npx @crxo/cli init --ci`.

## For AI coding agents

Run CRXO when a repo adds an AI SDK, a model, an MCP server, an agent tool or a prompt logger, or before a security review. It needs no login and returns in seconds.

| Need | Command |
| :--- | :--- |
| JSON result (CycloneDX 1.7) | `npx @crxo/cli audit --json` |
| SARIF 2.1.0 for code scanning | `npx @crxo/cli audit --sarif-out .crxo/crxo.sarif` |
| What changed between two commits | `npx @crxo/cli review --base <full-sha> --json` |
| Add the pull request check | `npx @crxo/cli init --ci --advisory --json` |
| 33-control Scorecard 2027 | `npx @crxo/cli audit --scorecard-2027` |
| Install the `/crxo` skill | `npx skills add robsaric/crxo-cli` |

Exit code `0` means no blockers. `1` means a blocker. A named command never prompts.

## What it checks

26 deterministic rules, `CRXO-001` to `CRXO-026`:

- **Models and data**: AI SDK inventory, pinned model versions, `store: false`, prompt logging, data regions.
- **Agents and MCP**: server inventory, pinned versions, wildcard tool permissions, secrets in config, skill files.
- **Your app**: row level security, webhook signatures, rate limits, lockfiles, tenant deletion.

Full list: https://crxo.com/cli

## CRXO and your scanners

Snyk, CodeQL and Claude Security find bugs for your engineers. CRXO turns each commit into proof for your buyer. Feed their results in with `--with-sarif`, `--with-snyk` or `--with-promptfoo`. Send CRXO's findings back with `--sarif-out`.

## Upgrading from 0.3

- A value declared in `crxo.config.json` no longer counts as verified. Your score can move.
- If you gate on `diff --fail-on-drift` with a committed `.crxo/ai-trust.json`, run `npx @crxo/cli audit` once and commit the new file. The pull request that updates it shows drift one last time.
- `preview` keeps its claim file in `~/.crxo/claims`, not in your repo.

## Links

- Why CRXO: https://crxo.com/why
- Live report: https://crxo.com/trust/caretrics
- Buyer verification MCP server: https://crxo.com/mcp
- AI Security Scorecard 2027: https://crxo.com/scorecard-2027
- Agent guide: https://crxo.com/llms.txt

Operated by Togetheren Inc. d/b/a CRXO (Ottawa, ON, Canada). Co-founded by Rob Saric and Raj Thukral (Certified CISO).

## License

MIT
