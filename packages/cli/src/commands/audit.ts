import fs from 'node:fs';
import path from 'node:path';
import { hasAiEvidence, commitEvidenceLabel, toCycloneDxBom, type AiTrustManifest } from '@crxo/schema';
import {
  buildScorecard2027FromManifest,
  renderAiTrustMarkdown,
  renderScorecard2027Csv,
  renderScorecard2027Markdown,
  renderScorecard2027Terminal,
  runDeterministicAudit,
  toSarifLog,
} from '../scanner';
import { CLI_VERSION } from '../scanner/bom';

export interface AuditCommandOptions {
  cwd: string;
  commit?: string;
  json: boolean;
  sarif?: boolean;
  sarifOutPath?: string;
  scorecard2027?: boolean;
  scorecardOutPath?: string;
  withSnykPath?: string;
  withPromptfooPath?: string;
  withSarifPath?: string;
  writeOutputs: boolean;
  compact?: boolean;
  onManifest?: (manifest: AiTrustManifest) => void;
}

function padRight(value: string, width: number): string {
  if (value.length >= width) return value.slice(0, width);
  return value + ' '.repeat(width - value.length);
}

export function executeAuditCommand(options: AuditCommandOptions): number {
  const result = runDeterministicAudit({
    cwd: options.cwd,
    commit: options.commit,
    withSnykPath: options.withSnykPath,
    withPromptfooPath: options.withPromptfooPath,
    withSarifPath: options.withSarifPath,
  });
  options.onManifest?.(result.manifest);

  const crxoDir = path.join(options.cwd, '.crxo');
  const manifestPath = path.join(crxoDir, 'ai-trust.json');
  const markdownPath = path.join(options.cwd, 'AI-TRUST.md');
  const json = JSON.stringify(toCycloneDxBom(result.manifest), null, 2) + '\n';
  const sarifJson =
    options.sarif || options.sarifOutPath
      ? JSON.stringify(toSarifLog(result.manifest, CLI_VERSION), null, 2) + '\n'
      : undefined;

  let writtenSarifRel: string | undefined;
  if (options.writeOutputs) {
    fs.mkdirSync(crxoDir, { recursive: true });
    fs.writeFileSync(manifestPath, json, 'utf8');
    fs.writeFileSync(
      markdownPath,
      renderAiTrustMarkdown(
        result.manifest,
        result.snykSummary,
        result.promptfooSummary,
        result.sarifSummary,
      ),
      'utf8',
    );
  }

  if (sarifJson && (options.sarifOutPath || (options.sarif && options.writeOutputs))) {
    const targetSarifPath = options.sarifOutPath
      ? path.resolve(options.cwd, options.sarifOutPath)
      : path.join(crxoDir, 'crxo.sarif');
    fs.mkdirSync(path.dirname(targetSarifPath), { recursive: true });
    fs.writeFileSync(targetSarifPath, sarifJson, 'utf8');
    writtenSarifRel = path.relative(options.cwd, targetSarifPath).replace(/\\/g, '/');
  }

  let writtenScorecardRels: string[] = [];
  const wantsScorecard = Boolean(options.scorecard2027 || options.scorecardOutPath);
  const scorecardEval = wantsScorecard
    ? buildScorecard2027FromManifest(result.manifest, result.governance2027)
    : undefined;

  if (scorecardEval) {
    if (options.scorecardOutPath) {
      const targetPath = path.resolve(options.cwd, options.scorecardOutPath);
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      const ext = path.extname(targetPath).toLowerCase();
      const payload =
        ext === '.csv'
          ? renderScorecard2027Csv(scorecardEval)
          : ext === '.json'
            ? JSON.stringify(scorecardEval, null, 2) + '\n'
            : renderScorecard2027Markdown(scorecardEval, result.manifest);
      fs.writeFileSync(targetPath, payload, 'utf8');
      writtenScorecardRels.push(path.relative(options.cwd, targetPath).replace(/\\/g, '/'));
    } else if (options.scorecard2027 && options.writeOutputs) {
      fs.mkdirSync(crxoDir, { recursive: true });
      const mdOut = path.join(crxoDir, 'scorecard-2027.md');
      const csvOut = path.join(crxoDir, 'scorecard-2027.csv');
      fs.writeFileSync(mdOut, renderScorecard2027Markdown(scorecardEval, result.manifest), 'utf8');
      fs.writeFileSync(csvOut, renderScorecard2027Csv(scorecardEval), 'utf8');
      writtenScorecardRels.push('.crxo/scorecard-2027.md', '.crxo/scorecard-2027.csv');
    }
  }

  if (options.scorecard2027 && scorecardEval) {
    if (options.json) {
      process.stdout.write(JSON.stringify(scorecardEval, null, 2) + '\n');
    } else {
      process.stdout.write(renderScorecard2027Terminal(scorecardEval, result.manifest));
      if (writtenScorecardRels.length > 0) {
        process.stdout.write(`Scorecard artifacts written: ${writtenScorecardRels.join(', ')}\n\n`);
      }
    }
    return result.manifest.crxo.postureSummary.blockersCount > 0 ? 1 : 0;
  }

  if (options.sarif && sarifJson) {
    process.stdout.write(sarifJson);
    return result.manifest.crxo.postureSummary.blockersCount > 0 ? 1 : 0;
  }

  if (options.json) {
    process.stdout.write(json);
    return result.manifest.crxo.postureSummary.blockersCount > 0 ? 1 : 0;
  }

  const { crxo } = result.manifest;

  if (options.compact) {
    const scoped = hasAiEvidence(result.manifest);
    const { readinessScore, blockersCount, warningsCount } = crxo.postureSummary;
    const providers = [...new Set(crxo.subprocessors.map(p => p.name.replace(/[^a-zA-Z0-9 .()_/-]/g, '?')))];
    const priorities = crxo.findings.filter(f => !f.passed)
      .sort((a, b) => Number(b.severity === 'blocker') - Number(a.severity === 'blocker'));
    process.stdout.write([
      '',
      scoped
        ? `AI Trust Score  ${readinessScore}/100`
        : 'Score unavailable. No supported AI SDK, model or MCP server found.',
      commitEvidenceLabel(result.manifest),
      ...(providers.length ? [`AI providers    ${providers.slice(0, 4).join(', ')}${providers.length > 4 ? ' and more' : ''}`] : []),
      `MCP servers     ${crxo.mcpServers.length}`,
      `Checks          ${crxo.findings.length} run, ${blockersCount} blocking, ${warningsCount} warnings`,
      '',
      ...(priorities.length ? ['Fix first:'] : []),
      ...priorities.slice(0, 2).map(f => `  ${f.ruleId}  ${f.remediation || f.summary}`),
      ...(options.writeOutputs ? ['Full report: AI-TRUST.md'] : []),
      'All findings: npx @crxo/cli audit',
      '',
    ].join('\n'));
    return blockersCount > 0 ? 1 : 0;
  }

  const lines: string[] = [
    '',
    `CRXO v${CLI_VERSION} - Deterministic AI Procurement & CycloneDX 1.7 AI-BOM Audit`,
    `${commitEvidenceLabel(result.manifest)} (${result.durationMs}ms, zero source code uploaded)`,
    '----------------------------------------------------------------------------------------------------',
    `${padRight('RULE', 10)} ${padRight('CONTROL', 24)} ${padRight('STATUS', 10)} SUMMARY`,
    '----------------------------------------------------------------------------------------------------',
  ];

  for (const f of crxo.findings) {
    const status = f.passed ? 'PASS' : f.severity.toUpperCase();
    lines.push(
      `${padRight(f.ruleId, 10)} ${padRight(f.caiqControlId, 24)} ${padRight(status, 10)} ${f.summary}`,
    );
  }

  lines.push(
    '----------------------------------------------------------------------------------------------------',
    hasAiEvidence(result.manifest)
      ? `AI Trust Score: ${crxo.postureSummary.readinessScore}/100`
      : 'Score unavailable. No supported AI SDK, model or MCP server found.',
    `Passed: ${crxo.postureSummary.passedCount}/${crxo.findings.length} | Warnings: ${crxo.postureSummary.warningsCount} | Blockers: ${crxo.postureSummary.blockersCount}`,
    `Subprocessors: ${crxo.subprocessors.length} | MCP Servers: ${crxo.mcpServers.length} | CSA AI-CAIQ v1.1 Answers: ${crxo.caiqBaselineAnswers.length}`,
  );

  if (result.snykSummary?.ingested) {
    lines.push(
      `Snyk Agent Scan: Ingested ${result.snykSummary.sourceFile} (${result.snykSummary.issueCount} issues, ${result.snykSummary.criticalOrHighCount} high/critical)`,
    );
  }

  if (result.promptfooSummary?.ingested) {
    lines.push(
      `Promptfoo Eval:  Ingested ${result.promptfooSummary.sourceFile} (${result.promptfooSummary.passedCount}/${result.promptfooSummary.totalTests} passed, ${result.promptfooSummary.failedCount} failed)`,
    );
  }

  if (result.sarifSummary?.ingested) {
    lines.push(
      `SARIF Triage:    Ingested ${result.sarifSummary.sourceFile} (${result.sarifSummary.toolNames.join(', ') || 'SARIF'}: ${result.sarifSummary.errorCount} errors, ${result.sarifSummary.warningCount} warnings)`,
    );
  }

  const writtenArtifacts: string[] = [];
  if (options.writeOutputs) {
    writtenArtifacts.push('AI-TRUST.md', '.crxo/ai-trust.json');
  }
  if (writtenSarifRel) {
    writtenArtifacts.push(writtenSarifRel);
  }
  if (writtenScorecardRels.length > 0) {
    writtenArtifacts.push(...writtenScorecardRels);
  }
  if (writtenArtifacts.length > 0) {
    lines.push(`Artifacts written: ${writtenArtifacts.join(', ')}`);
  }

  const nonPassing = [...crxo.findings]
    .filter((f) => !f.passed)
    .sort((a, b) => (a.severity === 'blocker' ? -1 : 1) - (b.severity === 'blocker' ? -1 : 1));

  if (crxo.postureSummary.blockersCount > 0) {
    lines.push(
      '',
      `Verdict: ACTION NEEDED (${crxo.postureSummary.blockersCount} blocker(s), ${crxo.postureSummary.warningsCount} warning(s))`,
    );
  } else if (hasAiEvidence(result.manifest)) {
    // A count, not a judgement: what passed, at which commit.
    lines.push(
      '',
      `Verdict: ${crxo.postureSummary.passedCount}/${crxo.findings.length} checks passed, 0 blockers`,
    );
  }

  if (nonPassing.length > 0) {
    lines.push('Priority fixes:');
    for (const item of nonPassing.slice(0, 4)) {
      const tag = item.severity === 'blocker' ? '[BLOCKER]' : '[WARN]   ';
      lines.push(`  ${tag} ${item.ruleId}: ${item.remediation || item.summary}`);
    }
    if (nonPassing.length > 4) {
      lines.push(`  ...and ${nonPassing.length - 4} more in AI-TRUST.md`);
    }
  }

  // The two next steps, shortest first. The score link is the share step.
  if (hasAiEvidence(result.manifest)) {
    lines.push('', 'Get your score link (your code is never uploaded):', '  npx @crxo/cli preview');
  }
  lines.push('', 'Check every pull request:', '  npx @crxo/cli init --ci --advisory');

  lines.push('');
  process.stdout.write(lines.join('\n'));

  return crxo.postureSummary.blockersCount > 0 ? 1 : 0;
}

export async function sendOptInAnonymousRuleTelemetry(params: {
  cwd: string;
  manifest: AiTrustManifest;
  apiBaseUrl: string;
  cliVersion: string;
}): Promise<void> {
  if (process.env.DO_NOT_TRACK === '1' || process.env.CRXO_TELEMETRY === '0') {
    return;
  }

  const hasNode = fs.existsSync(path.join(params.cwd, 'package.json'));
  const hasPy =
    fs.existsSync(path.join(params.cwd, 'pyproject.toml')) ||
    fs.existsSync(path.join(params.cwd, 'requirements.txt'));
  const hasRust = fs.existsSync(path.join(params.cwd, 'Cargo.toml'));
  const count = Number(hasNode) + Number(hasPy) + Number(hasRust);
  const ecosystem: 'node' | 'python' | 'rust' | 'polyglot' =
    count > 1 ? 'polyglot' : hasRust ? 'rust' : hasPy ? 'python' : 'node';

  const { postureSummary, findings } = params.manifest.crxo;
  const endpoint = `${params.apiBaseUrl.replace(/\/+$/, '')}/api/v1/telemetry/anonymous`;

  try {
    await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': `crxo-cli/${params.cliVersion}`,
      },
      body: JSON.stringify({
        cliVersion: params.cliVersion,
        ecosystem,
        readinessScore: postureSummary.readinessScore,
        passedCount: postureSummary.passedCount,
        failedRules: findings
          .filter((f) => !f.passed)
          .map((f) => ({ ruleId: f.ruleId, severity: f.severity })),
      }),
      signal: AbortSignal.timeout(1500),
    });
  } catch {
    // Best-effort opt-in telemetry never interrupts local CLI exit status
  }
}
