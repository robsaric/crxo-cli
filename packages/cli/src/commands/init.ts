import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_AGENTIGNORE_TEMPLATE } from '@crxo/skill';
import { slugifyProject } from '../scanner/files';

export interface InitCommandOptions {
  cwd: string;
  ci: boolean;
  force: boolean;
  json: boolean;
}

export interface InitCommandResult {
  writtenFiles: string[];
  skippedFiles: string[];
  ciWorkflowPath: string | null;
}

const GITHUB_WORKFLOW_REL_PATH = '.github/workflows/crxo-ai-trust.yml';

function inferProjectIdentity(cwd: string): { organizationName: string; projectSlug: string } {
  const pkgPath = path.join(cwd, 'package.json');
  let rawName = path.basename(cwd) || 'ai-app';
  if (fs.existsSync(pkgPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { name?: unknown };
      if (typeof parsed.name === 'string' && parsed.name.trim()) {
        rawName = parsed.name.trim().replace(/^@[^/]+\//, '');
      }
    } catch {
      // Fall back to directory basename
    }
  }
  const projectSlug = slugifyProject(rawName);
  const organizationName = rawName
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');

  return { organizationName: organizationName || 'My AI Organization', projectSlug };
}

function renderDefaultCrxoConfig(cwd: string): string {
  const { organizationName, projectSlug } = inferProjectIdentity(cwd);
  return (
    JSON.stringify(
      {
        organizationName,
        projectSlug,
        dataResidency: {
          primaryRegion: 'us-east-1',
          aiInferenceRegion: 'us',
        },
        llmPolicies: {
          zeroDataRetention: true,
          trainingOptOut: true,
          commercialApiOnly: true,
          promptLoggingRedacted: true,
        },
        dataDisposal: {
          ephemeralPreviewTtlHours: 48,
          customerDeletionSlaDays: 30,
          cascadeDeleteEnabled: true,
        },
        mcpAllowlist: [],
      },
      null,
      2,
    ) + '\n'
  );
}

export const DEFAULT_CRXO_CI_WORKFLOW = `name: CRXO AI Execution & Procurement Verification

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  crxo-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '20'

      - name: Run deterministic CRXO audit and export SARIF 2.1.0
        run: npx --yes @crxo/cli@latest audit --sarif-out .crxo/crxo.sarif

      - name: Upload CRXO SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: .crxo/crxo.sarif

      - name: Check AI posture drift on pull requests
        if: github.event_name == 'pull_request' && hashFiles('.crxo/ai-trust.json') != ''
        run: npx --yes @crxo/cli@latest diff --base origin/\${{ github.base_ref }} --fail-on-drift

      - name: Publish verified manifest to crxo.com/trust (optional paid workspace)
        if: github.event_name == 'push' && env.CRXO_CI_TOKEN != ''
        env:
          CRXO_CI_TOKEN: \${{ secrets.CRXO_CI_TOKEN }}
        run: npx --yes @crxo/cli@latest publish --token "$CRXO_CI_TOKEN"
`;

export function runInitFiles(options: Pick<InitCommandOptions, 'cwd' | 'ci' | 'force'>): InitCommandResult {
  const writtenFiles: string[] = [];
  const skippedFiles: string[] = [];

  const writeIfAllowed = (relPath: string, content: string) => {
    const absPath = path.join(options.cwd, relPath);
    if (fs.existsSync(absPath) && !options.force) {
      skippedFiles.push(relPath);
      return;
    }
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, content, 'utf8');
    writtenFiles.push(relPath);
  };

  writeIfAllowed('.agentignore', DEFAULT_AGENTIGNORE_TEMPLATE);
  writeIfAllowed('crxo.config.json', renderDefaultCrxoConfig(options.cwd));

  let ciWorkflowPath: string | null = null;
  if (options.ci) {
    writeIfAllowed(GITHUB_WORKFLOW_REL_PATH, DEFAULT_CRXO_CI_WORKFLOW);
    ciWorkflowPath = GITHUB_WORKFLOW_REL_PATH;
  }

  return { writtenFiles, skippedFiles, ciWorkflowPath };
}

export function executeInitCommand(options: InitCommandOptions): number {
  const result = runInitFiles(options);

  if (options.json) {
    process.stdout.write(
      JSON.stringify(
        {
          ...result,
          nextSteps: [
            'npx @crxo/cli audit',
            ...(result.ciWorkflowPath
              ? ['git add .agentignore crxo.config.json .github/workflows/crxo-ai-trust.yml']
              : ['npx @crxo/cli init --ci']),
          ],
        },
        null,
        2,
      ) + '\n',
    );
    return 0;
  }

  const lines: string[] = [
    '',
    'CRXO Repository Guardrails Initialized (Zero Source Code Uploaded)',
    '----------------------------------------------------------------------',
    `Written: ${result.writtenFiles.length > 0 ? result.writtenFiles.join(', ') : 'None (already exists; pass --force to overwrite)'}`,
    `Skipped: ${result.skippedFiles.length > 0 ? result.skippedFiles.join(', ') : 'None'}`,
    '',
    'Next steps:',
    '  1. Review declared ZDR & residency flags in crxo.config.json',
    '  2. Run `npx @crxo/cli audit` to verify your 0-100 AI Security Score',
    ...(options.ci
      ? ['  3. Commit .github/workflows/crxo-ai-trust.yml to enforce deterministic AI checks + SARIF on every PR']
      : ['  3. Run `npx @crxo/cli init --ci` to add the GitHub Actions SARIF + drift workflow']),
    '',
  ];

  process.stdout.write(lines.join('\n'));
  return 0;
}
