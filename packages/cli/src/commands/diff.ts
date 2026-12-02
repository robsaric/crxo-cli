import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { CycloneDxAiBomSchema, type AiTrustManifest } from '@crxo/schema';
import { runDeterministicAudit } from '../scanner';
import { diffAiTrustManifests } from '../scanner/diff';

export interface DiffCommandOptions {
  cwd: string;
  baseRefOrPath?: string;
  targetPath?: string;
  withSnykPath?: string;
  withPromptfooPath?: string;
  withSarifPath?: string;
  json: boolean;
  failOnDrift: boolean;
}

function loadBaselineManifest(cwd: string, baseRefOrPath?: string): AiTrustManifest {
  if (baseRefOrPath) {
    const candidatePath = path.resolve(cwd, baseRefOrPath);
    if (fs.existsSync(candidatePath) && fs.statSync(candidatePath).isFile()) {
      return CycloneDxAiBomSchema.parse(JSON.parse(fs.readFileSync(candidatePath, 'utf8')));
    }

    // Treat as git ref (e.g., HEAD~1, main, origin/main)
    try {
      const gitRaw = execFileSync('git', ['show', `${baseRefOrPath}:.crxo/ai-trust.json`], {
        cwd,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      return CycloneDxAiBomSchema.parse(JSON.parse(gitRaw));
    } catch {
      throw new Error(
        `Could not load baseline .crxo/ai-trust.json from path or git ref "${baseRefOrPath}".`,
      );
    }
  }

  // Default: try git HEAD:.crxo/ai-trust.json first, then working tree .crxo/ai-trust.json
  try {
    const headRaw = execFileSync('git', ['show', 'HEAD:.crxo/ai-trust.json'], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return CycloneDxAiBomSchema.parse(JSON.parse(headRaw));
  } catch {
    const localManifestPath = path.join(cwd, '.crxo', 'ai-trust.json');
    if (fs.existsSync(localManifestPath)) {
      return CycloneDxAiBomSchema.parse(JSON.parse(fs.readFileSync(localManifestPath, 'utf8')));
    }
    throw new Error(
      'No baseline .crxo/ai-trust.json found in git HEAD or .crxo/ai-trust.json. Run `npx @crxo/cli audit` first.',
    );
  }
}

export function executeDiffCommand(options: DiffCommandOptions): number {
  const baseManifest = loadBaselineManifest(options.cwd, options.baseRefOrPath);

  const currentManifest = options.targetPath
    ? CycloneDxAiBomSchema.parse(
        JSON.parse(fs.readFileSync(path.resolve(options.cwd, options.targetPath), 'utf8')),
      )
    : runDeterministicAudit({
        cwd: options.cwd,
        withSnykPath: options.withSnykPath,
        withPromptfooPath: options.withPromptfooPath,
        withSarifPath: options.withSarifPath,
      }).manifest;

  const report = diffAiTrustManifests(baseManifest, currentManifest);

  if (options.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const lines: string[] = [
      '',
      'CRXO Evidence Drift Check',
      `Baseline Commit: ${report.baseCommitSha.slice(0, 7)} -> Current: ${report.currentCommitSha.slice(0, 7)}`,
      '----------------------------------------------------------------------------------------',
    ];

    if (!report.hasDrift) {
      lines.push(report.summary);
    } else {
      for (const ch of report.changes) {
        const tag =
          ch.changeType === 'regressed'
            ? '[REGRESSED]'
            : ch.changeType === 'resolved'
              ? '[RESOLVED] '
              : `[${ch.changeType.toUpperCase().padEnd(9)}]`;
        lines.push(`${tag} (${ch.caiqControlId}) ${ch.detail}`);
      }
      lines.push(
        '----------------------------------------------------------------------------------------',
        report.summary,
      );
    }
    lines.push('');
    process.stdout.write(lines.join('\n'));
  }

  if (options.failOnDrift && report.hasDrift) {
    return 1;
  }
  return 0;
}
