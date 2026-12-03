import { performance } from 'node:perf_hooks';
import { parsePromptfooEvalFile } from '../adapters/promptfoo';
import { parseSarifReportFile } from '../adapters/sarif';
import { parseSnykAgentScanFile } from '../adapters/snyk-agent-scan';
import { buildAiTrustManifest, renderAiTrustMarkdown } from './bom';
import { collectRepoContext } from './files';
import { hasCleanCommit, readCommittedReport, resolveCommit } from './git-source';
import { runAllCrxoRules } from './rules';
import type {
  AuditRunResult,
  ExternalSarifSummary,
  PromptfooEvalSummary,
  SnykAgentScanSummary,
} from './types';

export { renderAiTrustMarkdown } from './bom';
export { diffAiTrustManifests, type AiTrustDiffReport, type ManifestFieldChange } from './diff';
export { toSarifLog, type SarifLog } from './sarif';
export {
  buildScorecard2027FromManifest,
  renderScorecard2027Csv,
  renderScorecard2027Markdown,
  renderScorecard2027Terminal,
} from './scorecard';
export * from './types';

export interface RunAuditOptions {
  cwd: string;
  commit?: string;
  withSnykPath?: string;
  withPromptfooPath?: string;
  withSarifPath?: string;
}

export function runDeterministicAudit(options: RunAuditOptions): AuditRunResult {
  const start = performance.now();
  const externalReports =
    options.withSnykPath || options.withPromptfooPath || options.withSarifPath;
  const ref = options.commit ?? (!externalReports && hasCleanCommit(options.cwd) ? 'HEAD' : undefined);
  const snapshot = ref ? resolveCommit(options.cwd, ref) : undefined;
  const ctx = collectRepoContext(options.cwd, snapshot);
  const committedReport = (file: string) => snapshot ? readCommittedReport(options.cwd, snapshot.commit, file) : undefined;
  const ruleOutput = runAllCrxoRules(ctx);

  let snykSummary: SnykAgentScanSummary | undefined;
  if (options.withSnykPath) {
    snykSummary = parseSnykAgentScanFile(options.withSnykPath, committedReport(options.withSnykPath));
  }

  let promptfooSummary: PromptfooEvalSummary | undefined;
  if (options.withPromptfooPath) {
    promptfooSummary = parsePromptfooEvalFile(options.withPromptfooPath, committedReport(options.withPromptfooPath));
  }

  let sarifSummary: ExternalSarifSummary | undefined;
  if (options.withSarifPath) {
    sarifSummary = parseSarifReportFile(options.withSarifPath, committedReport(options.withSarifPath));
  }

  const manifest = buildAiTrustManifest(
    ctx,
    ruleOutput,
    snykSummary,
    promptfooSummary,
    sarifSummary,
  );
  const durationMs = Math.round(performance.now() - start);

  return {
    manifest,
    findings: ruleOutput.findings,
    subprocessors: ruleOutput.subprocessors,
    mcpServers: ruleOutput.mcpServers,
    hasB2BSaasMarkers: ruleOutput.hasB2BSaasMarkers,
    durationMs,
    snykSummary,
    promptfooSummary,
    sarifSummary,
    governance2027: ctx.crxoConfig?.governance2027,
  };
}
