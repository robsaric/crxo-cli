import crypto from 'node:crypto';
import {
  CycloneDxAiBomSchema,
  commitEvidenceLabel,
  hasAiEvidence,
  buildCaiqBaselineAnswers,
  type AiTrustManifest,
} from '@crxo/schema';
import type { RuleExecutionOutput } from './rules';
import { slugifyProject } from './files';
import type {
  ExternalSarifSummary,
  PromptfooEvalSummary,
  ScannedRepoContext,
  SnykAgentScanSummary,
} from './types';

export const CLI_VERSION = '0.4.2';

export function buildAiTrustManifest(
  ctx: ScannedRepoContext,
  ruleOutput: RuleExecutionOutput,
  snykSummary?: SnykAgentScanSummary,
  promptfooSummary?: PromptfooEvalSummary,
  sarifSummary?: ExternalSarifSummary,
): AiTrustManifest {
  const nowIso = new Date().toISOString();
  const projectSlug = slugifyProject(ctx.crxoConfig?.projectSlug ?? ctx.projectName);
  const organizationName =
    ctx.crxoConfig?.organizationName?.trim() || ctx.projectName;

  const blockersCount = ruleOutput.findings.filter(
    (f) => !f.passed && f.severity === 'blocker',
  ).length;
  const warningsCount = ruleOutput.findings.filter(
    (f) => !f.passed && f.severity === 'warning',
  ).length;
  const passedCount = ruleOutput.findings.filter((f) => f.passed).length;

  // Deterministic readiness score: start at 100, deduct 20 per blocker and 4 per warning
  const readinessScore = Math.max(0, Math.min(100, 100 - blockersCount * 20 - warningsCount * 4));

  const caiqBaselineAnswers = buildCaiqBaselineAnswers({
    findings: ruleOutput.findings,
    subprocessors: ruleOutput.subprocessors,
    mcpServers: ruleOutput.mcpServers,
    commitSha: ctx.gitCommitSha,
    policies: ctx.crxoConfig?.llmPolicies,
  });

  const components: AiTrustManifest['components'] = [];
  const seenRefs = new Set<string>();

  for (const sdk of ruleOutput.detectedSdks) {
    const bomRef = `lib:${sdk.name}`;
    if (seenRefs.has(bomRef)) continue;
    seenRefs.add(bomRef);
    components.push({
      type: 'library',
      'bom-ref': bomRef,
      name: sdk.name,
      version: sdk.version,
      publisher: sdk.publisher,
      purl: sdk.purl,
      properties: [{ name: 'crxo:sourceFile', value: sdk.sourceFile }],
    });
  }

  for (const model of ruleOutput.detectedModels) {
    const bomRef = `model:${model.modelId}`;
    if (seenRefs.has(bomRef)) continue;
    seenRefs.add(bomRef);
    components.push({
      type: 'machine-learning-model',
      'bom-ref': bomRef,
      name: model.modelId,
      publisher: model.provider,
      properties: [
        { name: 'crxo:evidenceLocation', value: `${model.file}:${model.line}` },
        { name: 'crxo:mutableAlias', value: String(model.mutableAlias) },
      ],
    });
  }

  for (const server of ruleOutput.mcpServers) {
    const bomRef = `mcp:${server.serverName}`;
    if (seenRefs.has(bomRef)) continue;
    seenRefs.add(bomRef);
    components.push({
      type: 'application',
      'bom-ref': bomRef,
      name: server.serverName,
      properties: [
        { name: 'crxo:mcpTransport', value: server.transport },
        { name: 'crxo:versionPinned', value: String(server.versionPinned) },
        { name: 'crxo:configFile', value: server.configFile },
      ],
    });
  }

  if (snykSummary?.ingested) {
    components.push({
      type: 'data',
      'bom-ref': 'evidence:snyk-agent-scan',
      name: 'snyk-agent-scan',
      publisher: 'Snyk',
      properties: [
        { name: 'crxo:snykSourceFile', value: snykSummary.sourceFile },
        { name: 'crxo:snykIssueCount', value: String(snykSummary.issueCount) },
        { name: 'crxo:snykCriticalOrHigh', value: String(snykSummary.criticalOrHighCount) },
      ],
    });
  }

  if (promptfooSummary?.ingested) {
    components.push({
      type: 'data',
      'bom-ref': 'evidence:promptfoo-eval',
      name: 'promptfoo-eval',
      publisher: 'Promptfoo',
      properties: [
        { name: 'crxo:promptfooSourceFile', value: promptfooSummary.sourceFile },
        { name: 'crxo:promptfooTotalTests', value: String(promptfooSummary.totalTests) },
        { name: 'crxo:promptfooPassed', value: String(promptfooSummary.passedCount) },
        { name: 'crxo:promptfooFailed', value: String(promptfooSummary.failedCount) },
        ...(promptfooSummary.pluginIds.length > 0
          ? [{ name: 'crxo:promptfooPlugins', value: promptfooSummary.pluginIds.join(',') }]
          : []),
      ],
    });
  }

  if (sarifSummary?.ingested) {
    components.push({
      type: 'data',
      'bom-ref': 'evidence:sarif-security-triage',
      name: 'sarif-security-triage',
      publisher: sarifSummary.toolNames.join(', ') || 'SARIF Scanner',
      properties: [
        { name: 'crxo:sarifSourceFile', value: sarifSummary.sourceFile },
        { name: 'crxo:sarifTools', value: sarifSummary.toolNames.join(',') || 'SARIF Scanner' },
        { name: 'crxo:sarifTotalResults', value: String(sarifSummary.totalResults) },
        { name: 'crxo:sarifErrors', value: String(sarifSummary.errorCount) },
        { name: 'crxo:sarifWarnings', value: String(sarifSummary.warningCount) },
      ],
    });
  }

  const candidate: AiTrustManifest = {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: nowIso,
      tools: {
        components: [
          {
            type: 'application',
            name: '@crxo/cli',
            version: CLI_VERSION,
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': `app:${projectSlug}`,
        name: ctx.projectName,
        version: ctx.projectVersion,
      },
    },
    components,
    crxo: {
      schemaVersion: '1.0.0',
      organizationName,
      projectSlug,
      repoIdentifier: ctx.repoIdentifier,
      commitSha: ctx.gitCommitSha,
      provenance: ctx.provenance,
      branch: ctx.gitBranch,
      scannedAt: nowIso,
      snykAgentScanIngested: Boolean(snykSummary?.ingested),
      promptfooEvalIngested: Boolean(promptfooSummary?.ingested),
      postureSummary: {
        readinessScore,
        blockersCount,
        warningsCount,
        passedCount,
        // Static pattern matches cannot certify provider contracts or runtime logs.
        zeroPhiOrPiiLogsVerified: false,
        allLlmProvidersTrainingOptOut: false,
      },
      subprocessors: ruleOutput.subprocessors,
      mcpServers: ruleOutput.mcpServers,
      findings: ruleOutput.findings,
      caiqBaselineAnswers,
    },
  };

  // Version 1 requires a number. Never award points to an unscoped repository.
  // Display and automation use hasAiEvidence / scoreStatus to distinguish a real zero.
  if (!hasAiEvidence(candidate)) candidate.crxo.postureSummary.readinessScore = 0;

  // Validate strictly before returning or persisting
  return CycloneDxAiBomSchema.parse(candidate);
}

export function renderAiTrustMarkdown(
  manifest: AiTrustManifest,
  snykSummary?: SnykAgentScanSummary,
  promptfooSummary?: PromptfooEvalSummary,
  sarifSummary?: ExternalSarifSummary,
): string {
  const { crxo } = manifest;

  const lines: string[] = [
    `# AI Trust & Procurement Manifest: ${crxo.organizationName}`,
    '',
    commitEvidenceLabel(manifest) + '.',
    '',
    '> Verification Scope: CRXO verifies repository AI configuration, MCP guardrails, and declared subprocessor posture anchored to the referenced Git commit hash. Deployment, provider contracts and runtime behavior are outside a code scan.',
    '',
    '## Executive Posture Summary',
    '',
    '| Metric | Value |',
    '| :--- | :--- |',
    hasAiEvidence(manifest)
      ? `| AI Trust Score | ${crxo.postureSummary.readinessScore} / 100 |`
      : '| AI Trust Score | Unavailable: no supported AI SDK, model or MCP server found |',
    `| Passed Checks | ${crxo.postureSummary.passedCount} / ${crxo.findings.length} |`,
    `| Blockers | ${crxo.postureSummary.blockersCount} |`,
    `| Warnings | ${crxo.postureSummary.warningsCount} |`,
    `| Prompt/PII Log Redaction Check | ${crxo.postureSummary.zeroPhiOrPiiLogsVerified ? 'PASS' : 'NEEDS REVIEW'} |`,
    `| LLM Commercial Training Opt-Out | ${crxo.postureSummary.allLlmProvidersTrainingOptOut ? 'DECLARED' : 'NEEDS INPUT'} |`,
    `| CycloneDX AI-BOM Spec | ${manifest.bomFormat} ${manifest.specVersion} |`,
    `| Snyk Agent Scan Evidence | ${crxo.snykAgentScanIngested ? `Ingested (${snykSummary?.issueCount ?? 0} issues)` : 'Not attached'} |`,
    `| Promptfoo Eval Evidence | ${crxo.promptfooEvalIngested ? `Ingested (${promptfooSummary?.passedCount ?? 0}/${promptfooSummary?.totalTests ?? 0} passed, ${promptfooSummary?.failedCount ?? 0} failed)` : 'Not attached'} |`,
    `| External SARIF Security Triage | ${sarifSummary?.ingested ? `Ingested (${sarifSummary.toolNames.join(', ') || 'SARIF'}: ${sarifSummary.errorCount} errors, ${sarifSummary.warningCount} warnings)` : 'Not attached'} |`,
    '',
    '## Detected AI Subprocessors',
    '',
  ];

  if (crxo.subprocessors.length === 0) {
    lines.push('No external AI subprocessors detected in dependency manifests or environment templates.');
  } else {
    lines.push('| Subprocessor | Category | Package / Source | Region | ZDR | Training Opt-Out |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    for (const sp of crxo.subprocessors) {
      lines.push(
        `| ${sp.name} | ${sp.category} | \`${sp.packageOrEndpoint}\` | ${sp.declaredRegion} | ${sp.zeroDataRetentionVerified ? 'Verified' : 'Needs Input'} | ${sp.trainingOptOutVerified ? 'Verified' : 'Needs Input'} |`,
      );
    }
  }

  lines.push('', '## MCP Server Inventory', '');
  if (crxo.mcpServers.length === 0) {
    lines.push('Zero committed MCP server configurations detected.');
  } else {
    lines.push('| Server | Config File | Transport | Version Pinned | Auto-Approve | Env Vars Referenced |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    for (const mcp of crxo.mcpServers) {
      lines.push(
        `| ${mcp.serverName} | \`${mcp.configFile}\` | ${mcp.transport} | ${mcp.versionPinned ? 'Yes' : 'NO (BLOCKER)'} | ${mcp.autoApproveEnabled ? 'YES (BLOCKER)' : 'No'} | ${mcp.envVarsReferenced.join(', ') || 'None'} |`,
      );
    }
  }

  lines.push(
    '',
    `## ${crxo.findings.length}-Rule Deterministic Verification Ledger (CRXO-001 to CRXO-${String(crxo.findings.length).padStart(3, '0')})`,
    '',
  );
  lines.push('| Rule | CSA AI-CAIQ | Status | Summary | Evidence |');
  lines.push('| :--- | :--- | :--- | :--- | :--- |');
  for (const f of crxo.findings) {
    const statusLabel = f.passed ? 'PASS' : f.severity.toUpperCase();
    const evidence = f.evidenceFiles.slice(0, 3).join(', ') || 'Repository scan';
    lines.push(`| \`${f.ruleId}\` | ${f.caiqControlId} | ${statusLabel} | ${f.summary} | ${evidence} |`);
  }

  lines.push('', '## Top 25 CSA AI-CAIQ v1.1 Baseline Answers', '');
  lines.push('| ID | Domain | Status | Question | Answer |');
  lines.push('| :--- | :--- | :--- | :--- | :--- |');
  for (const q of crxo.caiqBaselineAnswers) {
    lines.push(`| ${q.questionId} | ${q.domain} | ${q.status} | ${q.question} | ${q.answer} |`);
  }

  lines.push(
    '',
    '---',
    'Generated locally by `@crxo/cli` (zero source code uploaded). Publish a live 48-hour AI Trust Passport and test a 15-row buyer security questionnaire at `https://crxo.com` via `npx @crxo/cli preview`.',
    '',
  );

  return lines.join('\n');
}
