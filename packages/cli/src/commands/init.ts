import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_AGENTIGNORE_TEMPLATE } from '@crxo/skill';
import { CLI_VERSION } from '../scanner/bom';
import { slugifyProject } from '../scanner/files';

export interface InitCommandOptions {
  cwd: string;
  ci: boolean;
  advisory?: boolean;
  force: boolean;
  json: boolean;
}

export interface InitCommandResult {
  writtenFiles: string[];
  skippedFiles: string[];
  ciWorkflowPath: string | null;
}

const REVIEW_PATH = '.github/workflows/crxo-review.yml';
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
        // Policy and residency fields stay absent until supplied by the project owner.
        mcpAllowlist: [],
      },
      null,
      2,
    ) + '\n'
  );
}

// Keep the existing job name for branch protection. A stored buyer baseline
// remains authoritative. Without one, compare committed trees instead.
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
    if: github.event_name != 'push' || !github.event.deleted
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38
        with:
          node-version: '24'
          package-manager-cache: false
      - name: Install the matching CLI outside the checkout
        working-directory: \${{ runner.temp }}
        run: |
          npm install --prefix "$RUNNER_TEMP/crxo" --ignore-scripts --no-audit --no-fund --no-save @crxo/cli@${CLI_VERSION}
          echo "$RUNNER_TEMP/crxo/node_modules/.bin" >> "$GITHUB_PATH"
      - name: Audit and enforce blocking findings
        id: audit
        run: |
          for file in .crxo .crxo/ai-trust.json .crxo/crxo.sarif AI-TRUST.md; do
            if [ -L "$file" ]; then echo "Refusing linked output $file"; exit 2; fi
          done
          rm -f .crxo/crxo.sarif
          status=0
          crxo audit --commit "$GITHUB_SHA" --sarif-out .crxo/crxo.sarif || status=$?
          test -s .crxo/crxo.sarif
          echo 'scanned=true' >> "$GITHUB_OUTPUT"
          exit "$status"
      - name: Upload SARIF to GitHub code scanning
        if: "!cancelled() && steps.audit.outputs.scanned == 'true'"
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934
        with:
          sarif_file: .crxo/crxo.sarif
      - name: Review buyer answers and enforce drift
        if: "!cancelled() && steps.audit.outputs.scanned == 'true' && github.event_name == 'pull_request'"
        env:
          BASE: \${{ github.event.pull_request.base.sha }}
        run: |
          if git cat-file -e "$BASE:.crxo/ai-trust.json" 2>/dev/null; then
            echo 'Enforcing the saved buyer baseline. The summary below compares code revisions.' >> "$GITHUB_STEP_SUMMARY"
            crxo review --expected "$GITHUB_SHA" --base "$BASE" --gate report >> "$GITHUB_STEP_SUMMARY"
            git show "$BASE:.crxo/ai-trust.json" > "$RUNNER_TEMP/baseline.json"
            crxo diff --base "$RUNNER_TEMP/baseline.json" --target .crxo/ai-trust.json --fail-on-drift
          else
            crxo review --expected "$GITHUB_SHA" --base "$BASE" --gate changes >> "$GITHUB_STEP_SUMMARY"
          fi
      # Optional paid update after a successful main push. This identifies a commit,
      # not a deployment. Omit the secret to keep all CRXO reporting local to CI.
      - name: Update the hosted report if configured
        if: success() && github.event_name == 'push' && github.ref == 'refs/heads/main'
        env:
          CRXO_CI_TOKEN: \${{ secrets.CRXO_CI_TOKEN }}
        run: |
          if [ -n "$CRXO_CI_TOKEN" ]; then
            crxo publish
          else
            echo "No CRXO_CI_TOKEN configured. Skipping publication."
          fi
`;

export const ADVISORY_CRXO_CI_WORKFLOW = `name: CRXO AI release review

on:
  pull_request:
  push:
    branches: [main, master]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  crxo-review:
    name: CRXO AI release review
    if: github.event_name != 'push' || !github.event.deleted
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: robsaric/crxo-cli@f8d5927586071301b52b46cffee463d0d260abe5
        with:
          expected: \${{ github.sha }}
          gate: report
`;

/**
 * The advisory workflow, with pushes limited to the repository's default branch.
 * Limiting the trigger (and not the job) keeps one check per pull request: a
 * job-level condition leaves a second, skipped check on every branch push.
 */
export function advisoryWorkflow(cwd: string): string {
  let branch: string | undefined;
  try {
    const ref = execFileSync('git', ['symbolic-ref', '--short', 'refs/remotes/origin/HEAD'], {
      cwd, stdio: ['ignore', 'pipe', 'ignore'], timeout: 1500,
    }).toString('utf8').trim();
    const name = ref.replace(/^origin\//, '');
    if (/^[A-Za-z0-9._/-]{1,100}$/.test(name)) branch = name;
  } catch {
    // No remote yet: keep the two common names.
  }
  return branch && branch !== 'main' && branch !== 'master'
    ? ADVISORY_CRXO_CI_WORKFLOW.replace('branches: [main, master]', "branches: ['" + branch + "']")
    : ADVISORY_CRXO_CI_WORKFLOW;
}

export function runInitFiles(options: Pick<InitCommandOptions, 'cwd' | 'ci' | 'advisory' | 'force'>): InitCommandResult {
  if (options.advisory && !options.ci) throw new Error('Use init --ci --advisory together.');
  const workflow = options.advisory ? REVIEW_PATH : GITHUB_WORKFLOW_REL_PATH;
  const files = ['.agentignore', 'crxo.config.json', ...(options.ci ? [workflow] : [])];
  // Never follow links into a different project, even with explicit overwrite.
  for (const file of files) {
    let current = options.cwd;
    for (const part of file.split('/')) {
      current = path.join(current, part);
      const stat = fs.lstatSync(current, { throwIfNoEntry: false });
      if (stat?.isSymbolicLink()) throw new Error('Refusing to scaffold through a symbolic link: ' + file);
    }
  }
  const writtenFiles: string[] = [];
  const skippedFiles: string[] = [];

  const writeIfAllowed = (relPath: string, content: string) => {
    const absPath = path.join(options.cwd, relPath);
    if (fs.existsSync(absPath) && !options.force) {
      skippedFiles.push(relPath);
      return;
    }
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, content, { encoding: 'utf8', flag: options.force ? 'w' : 'wx' });
    writtenFiles.push(relPath);
  };

  writeIfAllowed('.agentignore', DEFAULT_AGENTIGNORE_TEMPLATE);
  writeIfAllowed('crxo.config.json', renderDefaultCrxoConfig(options.cwd));

  let ciWorkflowPath: string | null = null;
  if (options.ci) {
    writeIfAllowed(workflow, options.advisory ? advisoryWorkflow(options.cwd) : DEFAULT_CRXO_CI_WORKFLOW);
    ciWorkflowPath = workflow;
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
              ? [`git add .agentignore crxo.config.json ${result.ciWorkflowPath}`]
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
    '  1. Check the project name in crxo.config.json',
    '  2. Run `npx @crxo/cli` for your AI Trust Score',
    ...(result.ciWorkflowPath
      ? result.skippedFiles.includes(result.ciWorkflowPath)
        ? [`  3. Kept ${result.ciWorkflowPath} unchanged. Review its existing settings.`]
        : [
            `  3. Review and commit ${result.ciWorkflowPath}. Open a pull request to test it.`,
            options.advisory
              ? '     It reports on every pull request. It never blocks a merge.'
              : '     Requires GitHub code scanning. Enforces audit and drift. A configured CRXO_CI_TOKEN enables publishing on successful main pushes.',
          ]
      : ['  3. Run `npx @crxo/cli init --ci --advisory` to check every pull request']),
    '',
  ];

  process.stdout.write(lines.join('\n'));
  return 0;
}
