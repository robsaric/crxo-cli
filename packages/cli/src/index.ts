import path from 'node:path';
import fs from 'node:fs';
import { hasAiEvidence, type AiTrustManifest } from '@crxo/schema';
import type { SupportedAgentTarget } from '@crxo/skill';
import { executeAuditCommand, sendOptInAnonymousRuleTelemetry } from './commands/audit';
import { guideFirstRun, isGuidedRun } from './commands/first-run';
import { review } from './commands/review';
import { executeDiffCommand } from './commands/diff';
import { executeInitCommand } from './commands/init';
import { executeInstallCommand } from './commands/install';
import { executePreviewCommand } from './commands/preview';
import { executePublishCommand } from './commands/publish';
import { issueReceipt, verifyReceipt } from './commands/receipt';
import { resolveCommit } from './scanner/git-source';
import { CLI_VERSION } from './scanner/bom';

const DEFAULT_API_BASE = process.env.CRXO_API_URL ?? 'https://crxo.com';
const VALID_TARGETS = new Set<SupportedAgentTarget>(['antigravity', 'claude', 'cursor', 'codex']);

function printHelp(): void {
  process.stdout.write(
    [
      `@crxo/cli v${CLI_VERSION} - Code-Verified Enterprise AI Procurement & CycloneDX 1.7 AI-BOM CLI`,
      '',
      'Usage:',
      '  npx @crxo/cli                Your AI Trust Score, then one key for a score link or the GitHub Action',
      '  npx @crxo/cli audit [--json] [--sarif] [--sarif-out <path>] [--scorecard-2027] [--scorecard-out <path>] [--commit <full-sha|HEAD>] [--with-sarif <path>] [--with-snyk <path>] [--with-promptfoo <path>] [--cwd <dir>] [--no-write] [--telemetry]',
      '  npx @crxo/cli review [--base <full-sha>] [--expected <full-sha>] [--gate report|new-blockers|blockers|changes] [--json]',
      '  npx @crxo/cli init [--ci [--advisory]] [--force] [--json] [--cwd <dir>]',
      '  npx @crxo/cli diff [--base <git-ref-or-file>] [--target <file>] [--with-sarif <path>] [--json] [--fail-on-drift]',
      '  crxo receipt issue --cwd <repo> --commit <full-sha> --repo <host/owner/repo> --org <supplier> --id <id> --out <new-dir>',
      '  crxo receipt verify --out <dir> --repo <host/owner/repo> --key-id <pinned-sha256> [--commit <current-full-sha> | --cwd <repo>] [--revocations <local-json-list>]',
      '  npx @crxo/cli preview [--commit HEAD] [--ref <source>] [--api-url <url>] [--with-sarif <path>] [--with-snyk <path>] [--with-promptfoo <path>] [--cwd <dir>] [--no-open]',
      '  npx @crxo/cli install [--all] [--targets antigravity,claude,cursor,codex] [--cwd <dir>]',
      '  npx @crxo/cli publish --token <CRXO_CI_TOKEN> [--slug <slug>] [--with-sarif <path>] [--with-promptfoo <path>] [--api-url <url>]',
      '',
      'Commands:',
      '  audit (check)  Run 26 deterministic local AI procurement checks (zero source upload)',
      '  review         Compare committed revisions and identify buyer answers to revisit',
      '  init           Add local defaults. --ci enforces checks with SARIF and optional publish.',
      '                 --ci --advisory adds a separate read-only release review.',
      '  diff           Compare current repo against baseline ai-trust.json to flag changed buyer claims',
      '  preview        Get your score link (unlisted, 48 hours). Your code is never uploaded.',
      '  install        Install /crxo agent skills for Antigravity, Claude Code, Cursor, and Codex',
      '  publish        Update a paid CRXO Trust Passport commit SHA and manifest from CI',
      '',
    ].join('\n'),
  );
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const command = args[0];

  // --help anywhere prints the usage and does nothing else: `audit --help` used to run a
  // scan and write AI-TRUST.md into the folder.
  if (command === 'help' || args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exitCode = 0;
    return;
  }

  if (command === '--version' || command === '-v' || command === 'version') {
    process.stdout.write(`${CLI_VERSION}\n`);
    process.exit(0);
  }

  const cwdArg = getFlagValue(args, '--cwd');
  const cwd = cwdArg ? path.resolve(cwdArg) : process.cwd();
  const withSnykPath = getFlagValue(args, '--with-snyk');
  const withPromptfooPath = getFlagValue(args, '--with-promptfoo');
  const withSarifPath = getFlagValue(args, '--with-sarif');
  const sarifOutPath = getFlagValue(args, '--sarif-out');
  const scorecardOutPath = getFlagValue(args, '--scorecard-out');
  const apiBaseUrl = getFlagValue(args, '--api-url') ?? DEFAULT_API_BASE;

  if (command === 'review') {
    const flags = new Map<string, string>();
    for (let i = 1; i < args.length; i++) {
      const key = args[i]!;
      if (key === '--json') continue;
      const value = args[++i];
      if (!['--base', '--expected', '--gate', '--cwd'].includes(key) || !value || value.startsWith('--') || flags.has(key)) {
        throw new Error('Invalid review arguments. See --help.');
      }
      flags.set(key, value);
    }
    const result = review(cwd, flags.get('--base') ?? 'none', flags.get('--gate') ?? 'report', flags.get('--expected'));
    process.stdout.write(args.includes('--json') ? JSON.stringify(result.outputs) + '\n' : result.summary);
    process.exitCode = result.stop ? 1 : 0;
    return;
  }

  if (command === 'receipt') {
    const required = (flag: string) => {
      const value = getFlagValue(args, flag);
      if (!value || value.startsWith('--')) throw new Error(`Missing ${flag}.`);
      return value;
    };
    const repository = required('--repo');
    const out = required('--out');
    if (args[1] === 'issue') {
      const receipt = issueReceipt({ cwd, repository, out, commit: required('--commit'),
        organization: required('--org'), receiptId: required('--id') });
      process.stdout.write(`Issued ${receipt.receiptId}. Pin issuer key SHA-256: ${receipt.keyId}\n`);
    } else if (args[1] === 'verify') {
      const policyFile = getFlagValue(args, '--revocations');
      const revoked: unknown = policyFile ? JSON.parse(fs.readFileSync(policyFile, 'utf8')) : [];
      if (!Array.isArray(revoked) || !revoked.every(v => typeof v === 'string')) throw new Error('Invalid local revocation list.');
      const result = verifyReceipt({ dir: out, repository, keyId: required('--key-id'),
        commit: getFlagValue(args, '--commit') ?? resolveCommit(cwd, 'HEAD').commit, revoked });
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
      if (result.status !== 'current') process.exitCode = 1;
    } else throw new Error('Use receipt issue or receipt verify.');
    return;
  }

  if (!command || command.startsWith('--') || command === 'audit' || command === 'check') {
    const guided = isGuidedRun(args, process.stdin.isTTY, process.stdout.isTTY, process.env);
    let auditedManifest: AiTrustManifest | undefined;
    const code = executeAuditCommand({
      cwd,
      commit: getFlagValue(args, '--commit'),
      json: args.includes('--json'),
      sarif: args.includes('--sarif'),
      sarifOutPath,
      scorecard2027: args.includes('--scorecard-2027'),
      scorecardOutPath,
      withSnykPath,
      withPromptfooPath,
      withSarifPath,
      compact: guided,
      writeOutputs: !args.includes('--no-write'),
      onManifest: (m) => {
        auditedManifest = m;
      },
    });
    const optInTelemetry =
      args.includes('--telemetry') || process.env.CRXO_ANONYMOUS_TELEMETRY === '1';
    if (optInTelemetry && auditedManifest) {
      await sendOptInAnonymousRuleTelemetry({
        cwd,
        manifest: auditedManifest,
        apiBaseUrl,
        cliVersion: CLI_VERSION,
      });
    }
    if (guided && auditedManifest) {
      const nextCode = await guideFirstRun({
        scoped: hasAiEvidence(auditedManifest),
        apiBaseUrl,
        setup: () => executeInitCommand({ cwd, ci: true, advisory: true, force: false, json: false }),
        preview: () => executePreviewCommand({ cwd, apiBaseUrl }),
      });
      // A successful optional step never masks a failing local audit.
      process.exitCode = code || nextCode;
      return;
    }
    process.exitCode = code;
    return;
  }

  if (command === 'init') {
    if (args.includes('--advisory') && !args.includes('--ci')) {
      throw new Error('Use init --ci --advisory to add the read-only workflow.');
    }
    const code = executeInitCommand({
      cwd,
      ci: args.includes('--ci'),
      advisory: args.includes('--advisory'),
      force: args.includes('--force'),
      json: args.includes('--json'),
    });
    process.exit(code);
  }

  if (command === 'diff') {
    const code = executeDiffCommand({
      cwd,
      baseRefOrPath: getFlagValue(args, '--base'),
      targetPath: getFlagValue(args, '--target'),
      withSnykPath,
      withPromptfooPath,
      withSarifPath,
      json: args.includes('--json'),
      failOnDrift: args.includes('--fail-on-drift'),
    });
    process.exit(code);
  }

  if (command === 'preview') {
    const commit = args.includes('--commit') ? getFlagValue(args, '--commit') : undefined;
    if (args.some(arg => arg.startsWith('--commit=')) ||
        (args.includes('--commit') && (commit !== 'HEAD' || args.lastIndexOf('--commit') !== args.indexOf('--commit') ||
          args.some(arg => /^--with-(sarif|snyk|promptfoo)(=|$)/.test(arg))))) {
      throw new Error('Use preview --commit HEAD without external report imports, or omit --commit.');
    }
    const code = await executePreviewCommand({
      cwd,
      apiBaseUrl,
      commit: commit === 'HEAD' ? commit : undefined,
      refSource: getFlagValue(args, '--ref'),
      withSnykPath,
      withPromptfooPath,
      withSarifPath,
      openBrowser: !args.includes('--no-open'),
    });
    process.exit(code);
  }

  if (command === 'install') {
    const rawTargets = getFlagValue(args, '--targets');
    const targets = rawTargets
      ? rawTargets
          .split(',')
          .map((t) => t.trim().toLowerCase())
          .filter((t): t is SupportedAgentTarget =>
            VALID_TARGETS.has(t as SupportedAgentTarget),
          )
      : undefined;

    const code = executeInstallCommand({
      cwd,
      all: args.includes('--all'),
      targets,
      includeGuardrails: !args.includes('--no-guardrails'),
    });
    process.exit(code);
  }

  if (command === 'publish') {
    const code = await executePublishCommand({
      cwd,
      apiBaseUrl,
      token: getFlagValue(args, '--token'),
      slug: getFlagValue(args, '--slug'),
      withSnykPath,
      withPromptfooPath,
      withSarifPath,
    });
    process.exit(code);
  }

  process.stderr.write(`Unknown command: ${command}\n\n`);
  printHelp();
  process.exit(1);
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`CRXO error: ${message}\n`);
  process.exit(1);
});
