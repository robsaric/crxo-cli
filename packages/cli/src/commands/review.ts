import { CRXO_RULES_BY_ID, type CrxoRuleId, FullCommitSchema, hasAiEvidence } from '@crxo/schema';
import { runDeterministicAudit, diffAiTrustManifests } from '../scanner';

const guidance = {
  policy: 'Confirm the revised vendor declaration and check supporting terms.',
  model: 'Confirm the configured model list and deployment before reusing model answers.',
  subprocessor: 'Recheck the provider inventory, data regions, retention and training terms.',
  mcp_server: 'Review agent endpoints, versions, permissions and approval boundaries.',
  rule: 'Review changed checks and update affected questionnaire answers.',
};

export function review(cwd: string, base: string, gate: string, expected?: string) {
  if (!['report', 'new-blockers', 'blockers', 'changes'].includes(gate)) throw new Error('Unknown gate');
  const scan = (commit: string) => runDeterministicAudit({ cwd, commit }).manifest;
  const current = scan('HEAD');
  const sha = FullCommitSchema.parse(current.crxo.commitSha);
  if (expected && expected !== sha) throw new Error('Unexpected checkout');
  const previous = base === 'none' ? undefined : scan(FullCommitSchema.parse(base));
  const diff = previous && diffAiTrustManifests(previous, current);
  const failures = current.crxo.findings.filter(f => !f.passed);
  const blockers = failures.filter(f => f.severity === 'blocker');
  const old = new Set(previous?.crxo.findings.filter(f => !f.passed && f.severity === 'blocker').map(f => f.ruleId));
  const added = blockers.filter(f => !old.has(f.ruleId));
  const enough = hasAiEvidence(current);
  const status = !enough ? 'insufficient' : blockers.length || diff?.hasDrift ? 'review' : diff ? 'unchanged' : 'snapshot';
  const stop = gate !== 'report' && (!enough || (gate === 'blockers' ? blockers.length > 0 :
    !diff || (gate === 'changes' ? diff.hasDrift : added.length > 0)));
  // Only closed vocabulary, validated SHA values and control/rule identifiers enter runner files.
  const controls = (diff?.impactedCaiqControls ?? []).filter(id => /^[A-Z0-9&-]+$/.test(id)).sort();
  const outputs = {
    commit: sha, baseline: previous?.crxo.commitSha ?? '', status, blockers: blockers.length,
    new_blockers: diff ? added.length : 'unknown', changes: diff ? diff.changes.length : 'unknown',
    controls: controls.join(','),
  };
  const lines = [
    '## CRXO AI release review', '',
    'Scanned `' + sha + '`' + (previous ? ' against `' + previous.crxo.commitSha + '`.' : '. Snapshot only. No baseline was supplied by this event.'),
    '', enough ? 'Repository configuration only. Confirm deployment and provider policies separately.' :
      '**Insufficient AI evidence.** Check scanner coverage and project scope before sharing any claims.',
    '', '**' + blockers.length + ' blocking checks, ' + (failures.length - blockers.length) + ' warnings.**',
    ...failures.map(f => '- ' + f.ruleId + ' ' + CRXO_RULES_BY_ID[f.ruleId as CrxoRuleId].title + ' (' + f.severity + ')' + (diff && added.includes(f) ? ' · newly blocking' : '')),
    '', '### Buyer answers to revisit',
  ];
  if (!diff) lines.push('Use the previous shipped SHA as base for a release comparison.');
  else if (!diff.hasDrift) lines.push('No tracked differences detected. Unobserved changes remain possible.');
  else {
    for (const key of Object.keys(guidance) as (keyof typeof guidance)[]) {
      const changes = diff.changes.filter(c => c.category === key);
      if (!changes.length) continue;
      const details = changes.map(c => c.changeType + ' ' + (key === 'rule' ? c.item : c.caiqControlId));
      lines.push('- ' + guidance[key] + ' ' + details.slice(0, 12).join(', ') + (details.length > 12 ? ' and ' + (details.length - 12) + ' more' : ''));
    }
  }
  lines.push('', 'Policy `' + gate + '` ' + (stop ? 'stopped this job. Strict comparisons require a baseline and all strict policies require AI evidence.' : 'allows this step to continue.'),
    '', 'For details, run the matching CRXO CLI locally with `audit --commit ' + sha + '`. No hosted report was updated.', '');
  return { outputs, stop, summary: lines.join('\n') };
}
