import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { commitEvidenceLabel, hasAiEvidence } from '@crxo/schema';
import { runDeterministicAudit } from '../scanner';
import { CLI_VERSION } from '../scanner/bom';

export interface PreviewCommandOptions {
  cwd: string;
  apiBaseUrl: string;
  withSnykPath?: string;
  withPromptfooPath?: string;
  withSarifPath?: string;
  refSource?: string;
  openBrowser?: boolean;
  commit?: 'HEAD';
}

function tryOpenBrowser(url: string): boolean {
  if (process.env.CI || process.env.NODE_ENV === 'test') {
    return false;
  }
  try {
    let child;
    if (process.platform === 'win32') {
      child = spawn('cmd.exe', ['/c', 'start', '', url], {
        detached: true,
        stdio: 'ignore',
      });
    } else if (process.platform === 'darwin') {
      child = spawn('open', [url], {
        detached: true,
        stdio: 'ignore',
      });
    } else {
      child = spawn('xdg-open', [url], {
        detached: true,
        stdio: 'ignore',
      });
    }
    child.on('error', () => { /* The printed URL remains available without a browser. */ });
    child.unref();
    return true;
  } catch {
    return false;
  }
}

// Ignore only the audit output paths when deciding whether HEAD represents
// the project. Always rescan that tree rather than trusting a saved report.
function previewCommit(options: PreviewCommandOptions): 'HEAD' | undefined {
  if (options.withSnykPath || options.withPromptfooPath || options.withSarifPath) return;
  const git = (...args: string[]) => execFileSync('git', args, {
    cwd: options.cwd, stdio: 'pipe', encoding: 'utf8',
  });
  try {
    git('rev-parse', '--verify', 'HEAD^{commit}');
    if (git('rev-parse', '--show-prefix').trim()) return;
    const changes = git('status', '--porcelain=v1', '--untracked-files=all', '--', '.',
      ':(exclude)AI-TRUST.md', ':(exclude).crxo/ai-trust.json');
    return changes ? undefined : 'HEAD';
  } catch {
    return;
  }
}

function privateClaimPath(cwd: string): string {
  const root = fs.realpathSync(os.homedir());
  const project = fs.realpathSync(cwd);
  const dir = path.join(root, '.crxo', 'claims');
  for (let parent = dir; ; parent = path.dirname(parent)) {
    if (parent === project || fs.existsSync(path.join(parent, '.git'))) {
      throw new Error('The CRXO claim directory must be outside a repository.');
    }
    if (parent === path.dirname(parent)) break;
  }
  for (const folder of [path.dirname(dir), dir]) {
    fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
    const stat = fs.lstatSync(folder);
    const unsafePermissions = process.getuid &&
      (stat.uid !== process.getuid() || (stat.mode & 0o022) !== 0);
    if (!stat.isDirectory() || unsafePermissions) {
      throw new Error('Unsafe CRXO claim directory. Use a private home directory.');
    }
  }
  if (process.platform !== 'win32' && (fs.statSync(dir).mode & 0o077)) {
    throw new Error('Restrict ~/.crxo/claims to your user before creating a preview.');
  }
  return path.join(dir, crypto.randomUUID() + '.json');
}

export async function executePreviewCommand(options: PreviewCommandOptions): Promise<number> {
  if (fs.existsSync(path.join(options.cwd, '.crxo', 'credentials.json'))) {
    process.stderr.write('Legacy .crxo/credentials.json found. Keep it out of Git and revoke any exposed claims. This file was left untouched.\n');
  }
  if (options.commit && (options.commit !== 'HEAD' || options.withSnykPath || options.withPromptfooPath || options.withSarifPath)) {
    throw new Error('Use preview --commit HEAD without external reports.');
  }
  const { manifest } = runDeterministicAudit({
    cwd: options.cwd,
    commit: options.commit ?? previewCommit(options),
    withSnykPath: options.withSnykPath,
    withPromptfooPath: options.withPromptfooPath,
    withSarifPath: options.withSarifPath,
  });
  if (!hasAiEvidence(manifest)) {
    process.stderr.write('Insufficient AI evidence. No preview was uploaded. Inspect the local audit for coverage.\n');
    return 1;
  }

  const credPath = privateClaimPath(options.cwd);
  const claimToken = crypto.randomBytes(32).toString('hex');
  const claimTokenHash = crypto.createHash('sha256').update(claimToken).digest('hex');

  const rawRef = (options.refSource ?? process.env.CRXO_REF ?? '').trim();
  const safeRefSource = /^[a-zA-Z0-9._:-]{1,64}$/.test(rawRef) ? rawRef : undefined;

  const endpoint = `${options.apiBaseUrl.replace(/\/+$/, '')}/api/v1/previews`;
  const response = await fetch(endpoint, {
    method: 'POST',
    redirect: 'error',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': `crxo-cli/${CLI_VERSION}`,
    },
    body: JSON.stringify({
      manifest,
      claimTokenHash,
      ...(safeRefSource ? { refSource: safeRefSource } : {}),
    }),
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => '');
    process.stderr.write(
      `Failed to create CRXO preview (${response.status}): ${errText || response.statusText}\n`,
    );
    return 1;
  }

  const data = (await response.json()) as {
    id: string;
    shortCode: string;
    previewUrl: string;
    expiresAt: string;
    snapshotsAvailable?: boolean;
  };

  fs.writeFileSync(
    credPath,
    JSON.stringify(
      {
        previewId: data.id,
        shortCode: data.shortCode,
        claimToken,
        createdAt: new Date().toISOString(),
        expiresAt: data.expiresAt,
      },
      null,
      2,
    ) + '\n',
    { encoding: 'utf8', mode: 0o600, flag: 'wx' },
  );

  // Only open an expected same-origin URL. cmd.exe interprets shell metacharacters.
  const shouldOpen = options.openBrowser !== false &&
    /^https?:\/\/[a-zA-Z0-9.:-]+\/p\/[a-zA-Z0-9_-]+$/.test(data.previewUrl) &&
    new URL(data.previewUrl).origin === new URL(endpoint).origin;
  const opened = shouldOpen ? tryOpenBrowser(data.previewUrl) : false;
  const { postureSummary } = manifest.crxo;

  process.stdout.write(
    [
      '',
      'CRXO unlisted preview. Anyone with this link can read it.',
      'Local scan: ' + commitEvidenceLabel(manifest),
      'Hosted evidence is supplier-submitted.',
      `Warnings: ${postureSummary.warningsCount} | Blockers: ${postureSummary.blockersCount}`,
      `Preview URL:     ${data.previewUrl}`,
      `Short Code:      ${data.shortCode}`,
      `Expires At:      ${data.expiresAt}`,
      ...(opened ? ['Browser:         Opened preview URL automatically (pass --no-open to disable).'] : []),
      '',
      'Review the report before sharing. Keep the claim token private.',
      `Claim file: ${credPath}`,
      ...(data.snapshotsAvailable === true ? (
        manifest.crxo.provenance?.source !== 'git-commit'
          ? ['For a dated public page, commit the changes you want to include and run preview --commit HEAD.']
            : ['Optional free public page: review the fields in your preview and verify ownership with GitHub.',
               'Select the private claim file above when asked. Paste its full path into the file picker (Cmd+Shift+G on macOS).',
               'Only publish information you approve. Keep the claim file private.']
      ) : []),
      '',
    ].join('\n'),
  );

  return 0;
}
