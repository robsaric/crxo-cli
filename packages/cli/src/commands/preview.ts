import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { CycloneDxAiBomSchema, toCycloneDxBom, type AiTrustManifest } from '@crxo/schema';
import { renderAiTrustMarkdown, runDeterministicAudit } from '../scanner';
import { CLI_VERSION } from '../scanner/bom';

export interface PreviewCommandOptions {
  cwd: string;
  apiBaseUrl: string;
  withSnykPath?: string;
  withPromptfooPath?: string;
  withSarifPath?: string;
  refSource?: string;
  openBrowser?: boolean;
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
    child.unref();
    return true;
  } catch {
    return false;
  }
}

export async function executePreviewCommand(options: PreviewCommandOptions): Promise<number> {
  const crxoDir = path.join(options.cwd, '.crxo');
  const manifestPath = path.join(crxoDir, 'ai-trust.json');
  const markdownPath = path.join(options.cwd, 'AI-TRUST.md');

  let manifest: AiTrustManifest;
  if (
    fs.existsSync(manifestPath) &&
    !options.withSnykPath &&
    !options.withPromptfooPath &&
    !options.withSarifPath
  ) {
    const raw = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as unknown;
    manifest = CycloneDxAiBomSchema.parse(raw);
  } else {
    const audit = runDeterministicAudit({
      cwd: options.cwd,
      withSnykPath: options.withSnykPath,
      withPromptfooPath: options.withPromptfooPath,
      withSarifPath: options.withSarifPath,
    });
    manifest = audit.manifest;
    fs.mkdirSync(crxoDir, { recursive: true });
    fs.writeFileSync(manifestPath, JSON.stringify(toCycloneDxBom(manifest), null, 2) + '\n', 'utf8');
    fs.writeFileSync(
      markdownPath,
      renderAiTrustMarkdown(
        manifest,
        audit.snykSummary,
        audit.promptfooSummary,
        audit.sarifSummary,
      ),
      'utf8',
    );
  }

  const claimToken = crypto.randomBytes(32).toString('hex');
  const claimTokenHash = crypto.createHash('sha256').update(claimToken).digest('hex');

  const rawRef = (options.refSource ?? process.env.CRXO_REF ?? '').trim();
  const safeRefSource = /^[a-zA-Z0-9._:-]{1,64}$/.test(rawRef) ? rawRef : undefined;

  const endpoint = `${options.apiBaseUrl.replace(/\/+$/, '')}/api/v1/previews`;
  const response = await fetch(endpoint, {
    method: 'POST',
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
  };

  fs.mkdirSync(crxoDir, { recursive: true });
  const credPath = path.join(crxoDir, 'credentials.json');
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
    'utf8',
  );

  const shouldOpen = options.openBrowser !== false;
  const opened = shouldOpen ? tryOpenBrowser(data.previewUrl) : false;
  const { postureSummary } = manifest.crxo;

  process.stdout.write(
    [
      '',
      'CRXO AI Security Score & Private Preview Ready (Zero Source Code Uploaded)',
      '--------------------------------------------------------------------------',
      `Readiness Score: ${postureSummary.readinessScore}/100 (${postureSummary.passedCount}/${manifest.crxo.findings.length} passed | ${postureSummary.warningsCount} warnings | ${postureSummary.blockersCount} blockers)`,
      `Preview URL:     ${data.previewUrl}`,
      `Short Code:      ${data.shortCode}`,
      `Expires At:      ${data.expiresAt}`,
      ...(opened ? ['Browser:         Opened preview URL automatically (pass --no-open to disable).'] : []),
      '',
      'Next step: Share the Preview URL above with your founder or team lead to review priority fixes,',
      'request hands-on security help, or publish crxo.com/trust/<org> when happy with your score.',
      'Claim token saved locally to .crxo/credentials.json (gitignored).',
      '',
    ].join('\n'),
  );

  return 0;
}
