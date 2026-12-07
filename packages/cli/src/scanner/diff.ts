import { CRXO_RULES_BY_ID, type AiTrustManifest, type CrxoRuleId } from '@crxo/schema';

export interface ManifestFieldChange {
  category: 'model' | 'subprocessor' | 'mcp_server' | 'policy' | 'rule';
  changeType: 'added' | 'removed' | 'changed' | 'regressed' | 'resolved';
  item: string;
  detail: string;
  caiqControlId: string;
}

export interface AiTrustDiffReport {
  baseCommitSha: string;
  currentCommitSha: string;
  hasDrift: boolean;
  hasRegressions: boolean;
  changes: ManifestFieldChange[];
  impactedCaiqControls: string[];
  summary: string;
}

function extractModels(manifest: AiTrustManifest): Map<string, string> {
  const models = new Map<string, string>();
  for (const comp of manifest.components) {
    if (comp.type === 'machine-learning-model') {
      models.set(comp.name, comp.publisher ?? 'Unknown');
    }
  }
  return models;
}

export function diffAiTrustManifests(
  base: AiTrustManifest,
  current: AiTrustManifest,
): AiTrustDiffReport {
  const changes: ManifestFieldChange[] = [];

  // 1. Foundation Model Drift (AIS-01 / MDS-03)
  const baseModels = extractModels(base);
  const currModels = extractModels(current);

  for (const [modelName, publisher] of currModels.entries()) {
    if (!baseModels.has(modelName)) {
      changes.push({
        category: 'model',
        changeType: 'added',
        item: modelName,
        detail: `New model detected (${publisher}): ${modelName}`,
        caiqControlId: 'MDS-03',
      });
    }
  }
  for (const [modelName, publisher] of baseModels.entries()) {
    if (!currModels.has(modelName)) {
      changes.push({
        category: 'model',
        changeType: 'removed',
        item: modelName,
        detail: `Model removed (${publisher}): ${modelName}`,
        caiqControlId: 'MDS-03',
      });
    }
  }

  // 2. Subprocessor & ZDR / Region Drift (STA-03 / DSP-04 / DSP-09)
  const baseSubs = new Map(
    base.crxo.subprocessors.map((s) => [`${s.name.toLowerCase()}::${s.category}`, s]),
  );
  const currSubs = new Map(
    current.crxo.subprocessors.map((s) => [`${s.name.toLowerCase()}::${s.category}`, s]),
  );

  for (const [key, sub] of currSubs.entries()) {
    const prev = baseSubs.get(key);
    if (!prev) {
      changes.push({
        category: 'subprocessor',
        changeType: 'added',
        item: sub.name,
        detail: `Added subprocessor ${sub.name} (${sub.category}, region: ${sub.declaredRegion})`,
        caiqControlId: 'STA-03',
      });
      continue;
    }
    if ((prev.declaredRegion ?? '') !== (sub.declaredRegion ?? '')) {
      changes.push({
        category: 'subprocessor',
        changeType: 'changed',
        item: sub.name,
        detail: `Region changed for ${sub.name}: ${prev.declaredRegion ?? 'Unspecified'} -> ${sub.declaredRegion ?? 'Unspecified'}`,
        caiqControlId: 'DSP-09',
      });
    }
    if (prev.zeroDataRetentionVerified !== sub.zeroDataRetentionVerified) {
      changes.push({
        category: 'subprocessor',
        changeType: sub.zeroDataRetentionVerified ? 'resolved' : 'regressed',
        item: sub.name,
        detail: `Zero-Data-Retention status changed for ${sub.name}: ${String(prev.zeroDataRetentionVerified)} -> ${String(sub.zeroDataRetentionVerified)}`,
        caiqControlId: 'DSP-04',
      });
    }
  }

  for (const [key, prev] of baseSubs.entries()) {
    if (!currSubs.has(key)) {
      changes.push({
        category: 'subprocessor',
        changeType: 'removed',
        item: prev.name,
        detail: `Removed subprocessor ${prev.name} (${prev.category})`,
        caiqControlId: 'STA-03',
      });
    }
  }

  // Compare the specific declarations, even if both scans have the same
  // rule result. Unknown is distinct from both true and false.
  for (const [ruleId, key, control] of [
    ['CRXO-003', 'zeroDataRetention', 'DSP-04'],
    ['CRXO-004', 'trainingOptOut', 'DSP-05'],
  ] as const) {
    const value = (manifest: AiTrustManifest) =>
      manifest.crxo.findings.find(f => f.ruleId === ruleId)?.evidenceFiles
        .find(citation => citation.startsWith(`crxo.config.json (declared ${key}=`));
    if (value(base) !== value(current)) {
      changes.push({
        category: 'policy', changeType: 'changed', item: ruleId,
        detail: `The ${key} declaration changed. Recheck affected provider terms.`,
        caiqControlId: control,
      });
    }
  }

  // 3. MCP Server & Agent Tool Permission Drift (MCP-01 / MCP-02 / MCP-03)
  const serverKey = (s: AiTrustManifest['crxo']['mcpServers'][number]) =>
    JSON.stringify([s.configFile, s.serverName]);
  const baseMcp = new Map(base.crxo.mcpServers.map((s) => [serverKey(s), s]));
  const currMcp = new Map(current.crxo.mcpServers.map((s) => [serverKey(s), s]));

  for (const [key, srv] of currMcp.entries()) {
    const name = srv.serverName;
    const prev = baseMcp.get(key);
    if (!prev) {
      changes.push({
        category: 'mcp_server',
        changeType: srv.versionPinned && !srv.autoApproveEnabled ? 'added' : 'regressed',
        item: name,
        detail: `Added MCP server "${name}" (${srv.transport}, pinned=${String(srv.versionPinned)}, autoApprove=${String(srv.autoApproveEnabled)})`,
        caiqControlId: srv.versionPinned ? 'MCP-01' : 'MCP-02',
      });
      continue;
    }
    if (prev.transport !== srv.transport || prev.commandOrUrl !== srv.commandOrUrl ||
        JSON.stringify([...prev.envVarsReferenced].sort()) !== JSON.stringify([...srv.envVarsReferenced].sort())) {
      changes.push({
        category: 'mcp_server', changeType: 'changed', item: name,
        detail: 'An MCP transport, command, endpoint origin or referenced environment key changed. Review tool access.',
        caiqControlId: 'MCP-01',
      });
    }
    if (prev.versionPinned !== srv.versionPinned) {
      changes.push({
        category: 'mcp_server',
        changeType: srv.versionPinned ? 'resolved' : 'regressed',
        item: name,
        detail: `MCP version pinning changed on "${name}": ${String(prev.versionPinned)} -> ${String(srv.versionPinned)}`,
        caiqControlId: 'MCP-02',
      });
    }
    if (prev.autoApproveEnabled !== srv.autoApproveEnabled) {
      changes.push({
        category: 'mcp_server',
        changeType: srv.autoApproveEnabled ? 'regressed' : 'resolved',
        item: name,
        detail: `MCP autoApprove changed on "${name}": ${String(prev.autoApproveEnabled)} -> ${String(srv.autoApproveEnabled)}`,
        caiqControlId: 'MCP-03',
      });
    }
  }

  for (const [key, { serverName: name }] of baseMcp.entries()) {
    if (!currMcp.has(key)) {
      changes.push({
        category: 'mcp_server',
        changeType: 'removed',
        item: name,
        detail: `Removed MCP server "${name}"`,
        caiqControlId: 'MCP-01',
      });
    }
  }

  // 4. Deterministic Rule Posture Transitions
  const baseRules = new Map(base.crxo.findings.map((f) => [f.ruleId, f]));
  for (const currFinding of current.crxo.findings) {
    const prevFinding = baseRules.get(currFinding.ruleId);
    if (!prevFinding) continue;
    if (prevFinding.passed !== currFinding.passed) {
      const ruleMeta = CRXO_RULES_BY_ID[currFinding.ruleId as CrxoRuleId];
      changes.push({
        category: 'rule',
        changeType: currFinding.passed ? 'resolved' : 'regressed',
        item: currFinding.ruleId,
        detail: `${currFinding.ruleId} (${currFinding.title}): ${prevFinding.passed ? 'PASS' : 'FAIL'} -> ${currFinding.passed ? 'PASS' : currFinding.severity.toUpperCase()}`,
        caiqControlId: ruleMeta?.caiqControlId ?? currFinding.caiqControlId,
      });
    }
  }

  const impactedCaiqControls = Array.from(new Set(changes.map((c) => c.caiqControlId)));
  const hasDrift = changes.length > 0;
  const hasRegressions = changes.some((c) => c.changeType === 'regressed');

  const summary = !hasDrift
    ? `No changes detected in the compared fields since ${base.crxo.commitSha.slice(0, 7)}. Confirm runtime and policy changes separately.`
    : `${changes.length} evidence change(s) detected (${base.crxo.commitSha.slice(0, 7)} -> ${current.crxo.commitSha.slice(0, 7)}). ${impactedCaiqControls.length} buyer security control(s) (${impactedCaiqControls.join(', ')}) need fresh review.`;

  return {
    baseCommitSha: base.crxo.commitSha,
    currentCommitSha: current.crxo.commitSha,
    hasDrift,
    hasRegressions,
    changes,
    impactedCaiqControls,
    summary,
  };
}
