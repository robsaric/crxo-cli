import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { CycloneDxAiBomSchema, type AiTrustManifest } from '@crxo/schema';
import { runDeterministicAudit } from '../scanner';
import { resolveCommit } from '../scanner/git-source';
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
      const gitRaw = execFileSync('git', ['--no-replace-objects', 'show', '--end-of-options', `${baseRefOrPath}:.crxo/ai-trust.json`], {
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
    const headRaw = execFileSync('git', ['--no-replace-objects', 'show', 'HEAD:.crxo/ai-trust.json'], {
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

// 0.3 counted some declarations as verified. Comparing those values directly
// to a current scan can manufacture regressions on an unchanged checkout.
// Only normalize known migration differences against the exact historical tree.
// Preserve explicit artifact comparisons and fail conservatively on ambiguous data.
function comparableBaseline(options: DiffCommandOptions, saved: AiTrustManifest) {
  if (!saved.metadata.tools.components.some(t => /^0\.3\.\d+$/.test(t.version))) {
    return { manifest: saved, notice: '' };
  }
  const fallback = {
    manifest: saved,
    notice: 'Comparing the saved 0.3 report directly. Changed scanner rules can appear as drift. Review old policy defaults and regenerate the baseline after checking the differences.',
  };
  if (process.env.CRXO_RESCAN_BASELINE !== '1') {
    return {
      manifest: saved,
      notice: fallback.notice + ' For a separate source comparison, set CRXO_RESCAN_BASELINE=1 to request a rescan of an eligible recorded Git baseline.',
    };
  }
  const { cwd, baseRefOrPath } = options;
  const { commitSha, provenance, snykAgentScanIngested, promptfooEvalIngested } = saved.crxo;
  if (options.targetPath || options.withSarifPath || options.withSnykPath || options.withPromptfooPath ||
      (baseRefOrPath && fs.existsSync(path.resolve(cwd, baseRefOrPath))) ||
      provenance?.source !== 'git-commit' || !provenance.tree || snykAgentScanIngested || promptfooEvalIngested ||
      saved.components.some(c => c['bom-ref'] === 'evidence:sarif-security-triage')) return fallback;
  try {
    const git = (...args: string[]) => execFileSync('git', ['--no-replace-objects', ...args], {
      cwd, stdio: 'pipe', encoding: 'utf8',
    }).trim();
    const ref = git('rev-parse', '--verify', '--end-of-options', (baseRefOrPath ?? 'HEAD') + '^{commit}');
    // Keep local fallback files and a ref that moved since loading out of normalization.
    const pinned = CycloneDxAiBomSchema.parse(JSON.parse(git('cat-file', 'blob', ref + ':.crxo/ai-trust.json')));
    if (JSON.stringify(pinned) !== JSON.stringify(saved)) return fallback;
    if (resolveCommit(cwd, commitSha).tree !== provenance.tree) return fallback;
    git('merge-base', '--is-ancestor', commitSha, ref);
    const manifest = runDeterministicAudit({ cwd, commit: commitSha }).manifest;
    const migration = diffAiTrustManifests(saved, manifest);
    if (migration.changes.some(change =>
      !(change.category === 'policy' ||
        (change.category === 'subprocessor' && change.caiqControlId === 'DSP-04') ||
        (change.category === 'rule' && change.item === 'CRXO-003')))) return fallback;
    const controls = migration.impactedCaiqControls.join(', ') || 'none';
    return {
      manifest,
      notice: `Re-scanned the recorded 0.3 baseline commit using current rules. The drift gate compares source changes under those rules. Historical report differences at that commit affect controls: ${controls}. Review old declarations and refresh the saved report. Use --base <file> for direct artifact comparison.`,
    };
  } catch {
    return fallback;
  }
}

export function executeDiffCommand(options: DiffCommandOptions): number {
  const { manifest: baseManifest, notice } = comparableBaseline(options, loadBaselineManifest(options.cwd, options.baseRefOrPath));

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

  if (notice) {
    process.stderr.write(`CRXO upgrade: ${notice}\n`);
    if (options.json) report.summary += ` ${notice}`;
  }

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
