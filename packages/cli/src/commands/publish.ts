import fs from 'node:fs';
import path from 'node:path';
import { hasAiEvidence, toCycloneDxBom } from '@crxo/schema';
import { renderAiTrustMarkdown, runDeterministicAudit } from '../scanner';
import { CLI_VERSION } from '../scanner/bom';

export interface PublishCommandOptions {
  cwd: string;
  apiBaseUrl: string;
  token?: string;
  slug?: string;
  withSnykPath?: string;
  withPromptfooPath?: string;
  withSarifPath?: string;
}

export async function executePublishCommand(options: PublishCommandOptions): Promise<number> {
  const ciToken = options.token ?? process.env.CRXO_CI_TOKEN;
  if (!ciToken) {
    process.stderr.write(
      'Missing CRXO CI token. Pass --token <CRXO_CI_TOKEN> or set CRXO_CI_TOKEN in your CI environment.\n',
    );
    return 1;
  }

  const audit = runDeterministicAudit({
    cwd: options.cwd,
    commit: 'HEAD',
    withSnykPath: options.withSnykPath,
    withPromptfooPath: options.withPromptfooPath,
    withSarifPath: options.withSarifPath,
  });

  if (!hasAiEvidence(audit.manifest)) {
    process.stderr.write('Insufficient AI evidence. The hosted report was not updated. Review its previous revision before sharing.\n');
    return 1;
  }

  const crxoDir = path.join(options.cwd, '.crxo');
  fs.mkdirSync(crxoDir, { recursive: true });
  fs.writeFileSync(
    path.join(crxoDir, 'ai-trust.json'),
    JSON.stringify(toCycloneDxBom(audit.manifest), null, 2) + '\n',
    'utf8',
  );
  fs.writeFileSync(
    path.join(options.cwd, 'AI-TRUST.md'),
    renderAiTrustMarkdown(
      audit.manifest,
      audit.snykSummary,
      audit.promptfooSummary,
      audit.sarifSummary,
    ),
    'utf8',
  );

  const slug = options.slug ?? audit.manifest.crxo.projectSlug;
  const endpoint = `${options.apiBaseUrl.replace(/\/+$/, '')}/api/v1/webhooks/github`;

  const response = await fetch(endpoint, {
    method: 'POST',
    redirect: 'error',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${ciToken}`,
      'User-Agent': `crxo-cli/${CLI_VERSION}`,
    },
    body: JSON.stringify({
      slug,
      commitSha: audit.manifest.crxo.commitSha,
      manifest: audit.manifest,
    }),
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => '');
    process.stderr.write(
      `Failed to publish CRXO manifest (${response.status}): ${errText || response.statusText}\n`,
    );
    return 1;
  }

  const payload = (await response.json()) as {
    slug: string;
    commitSha: string;
    passportUrl: string;
  };

  const { blockersCount } = audit.manifest.crxo.postureSummary;
  process.stdout.write(
    [
      '',
      'CRXO CI Commit Attestation Published',
      '----------------------------------------------------------------------',
      `Passport URL: ${payload.passportUrl}`,
      `Slug:         ${payload.slug}`,
      `Commit SHA:   ${payload.commitSha.slice(0, 7)}`,
      `Blockers:     ${blockersCount}`,
      ...(blockersCount > 0
        ? [
            '',
            `The report is updated and shows ${blockersCount === 1 ? '1 open blocker' : `${blockersCount} open blockers`}.`,
            'To fail a build on blockers, run: npx @crxo/cli audit',
          ]
        : []),
      '',
    ].join('\n'),
  );

  // The report is updated, so the command succeeded. Publishing reports a
  // commit, blockers included. Failing a build on blockers is the job of `audit`.
  return 0;
}
