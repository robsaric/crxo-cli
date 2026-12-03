import {
  commitEvidenceLabel,
  evaluateScorecard2027,
  type AiTrustManifest,
  type Governance2027Declaration,
  type Scorecard2027Evaluation,
} from '@crxo/schema';

function padRight(value: string, width: number): string {
  if (value.length >= width) return value.slice(0, width);
  return value + ' '.repeat(width - value.length);
}

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

export function buildScorecard2027FromManifest(
  manifest: AiTrustManifest,
  governance2027?: Record<string, Governance2027Declaration>,
): Scorecard2027Evaluation {
  return evaluateScorecard2027(manifest, governance2027);
}

export function renderScorecard2027Terminal(
  evaluation: Scorecard2027Evaluation,
  manifest: AiTrustManifest,
): string {
  const { blocks, totals } = evaluation;
  const lines: string[] = [
    '',
    `AI Security Scorecard 2027 - ${evaluation.organizationName}`,
    `${commitEvidenceLabel(manifest)}`,
    '----------------------------------------------------------------------------------------------------',
    `${padRight('BLOCK', 42)} ${padRight('POINTS', 12)} ${padRight('SCORE %', 10)} ${padRight('CODE-VERIFIED', 16)} UNSCORED`,
    '----------------------------------------------------------------------------------------------------',
    `${padRight(blocks.A.blockTitle, 42)} ${padRight(`${blocks.A.earnedPoints}/${blocks.A.maxPoints}`, 12)} ${padRight(`${blocks.A.scorePercent}%`, 10)} ${padRight(String(blocks.A.verifiedInCodeCount), 16)} ${blocks.A.unscoredCount}`,
    `${padRight(blocks.B.blockTitle, 42)} ${padRight(`${blocks.B.earnedPoints}/${blocks.B.maxPoints}`, 12)} ${padRight(`${blocks.B.scorePercent}%`, 10)} ${padRight(String(blocks.B.verifiedInCodeCount), 16)} ${blocks.B.unscoredCount}`,
    `${padRight(blocks.C.blockTitle, 42)} ${padRight(`${blocks.C.earnedPoints}/${blocks.C.maxPoints}`, 12)} ${padRight(`${blocks.C.scorePercent}%`, 10)} ${padRight(String(blocks.C.verifiedInCodeCount), 16)} ${blocks.C.unscoredCount}`,
    '----------------------------------------------------------------------------------------------------',
    `Total: ${totals.earnedPoints}/66 (${totals.scorePercent}%) | Code-Verified: ${totals.verifiedInCodeCount}/33 | Declared Policy: ${totals.declaredPolicyCount} | Unscored: ${totals.unscoredCount} | Zeros to Fix: ${totals.zerosToFixCount}`,
    '----------------------------------------------------------------------------------------------------',
  ];

  for (const row of evaluation.rows) {
    const scoreStr = row.score === null ? ' - ' : `${row.score}/2`;
    lines.push(
      `${padRight(row.id, 5)} ${padRight(scoreStr, 6)} ${padRight(row.provenance, 22)} ${row.control.slice(0, 65)}${row.control.length > 65 ? '...' : ''}`,
    );
  }

  lines.push('');
  return lines.join('\n');
}

export function renderScorecard2027Markdown(
  evaluation: Scorecard2027Evaluation,
  manifest: AiTrustManifest,
): string {
  const { blocks, totals } = evaluation;
  const lines: string[] = [
    `# AI Security Scorecard 2027: ${evaluation.organizationName}`,
    '',
    commitEvidenceLabel(manifest) + '.',
    '',
    '> **Evidence Provenance Rule**: `VERIFIED_IN_CODE` rows are deterministically scored from repository configuration and dependencies at the referenced commit (`0 = not in place`, `1 = partly in place`, `2 = in place and evidenced`). Non-code staff/IT (`Block B`) and legal (`Block C`) controls are never fabricated by CRXO: they appear as `DECLARED_POLICY` when configured in `crxo.config.json` (`governance2027`) or `NEEDS_FOUNDER_INPUT` when unscored.',
    '',
    '## Scorecard Summary',
    '',
    '| Block | Score | Max | Score % | Code-Verified | Declared Policy | Unscored |',
    '| :--- | ---: | ---: | ---: | ---: | ---: | ---: |',
    `| ${blocks.A.blockTitle} | ${blocks.A.earnedPoints} | ${blocks.A.maxPoints} | ${blocks.A.scorePercent}% | ${blocks.A.verifiedInCodeCount} | ${blocks.A.declaredPolicyCount} | ${blocks.A.unscoredCount} |`,
    `| ${blocks.B.blockTitle} | ${blocks.B.earnedPoints} | ${blocks.B.maxPoints} | ${blocks.B.scorePercent}% | ${blocks.B.verifiedInCodeCount} | ${blocks.B.declaredPolicyCount} | ${blocks.B.unscoredCount} |`,
    `| ${blocks.C.blockTitle} | ${blocks.C.earnedPoints} | ${blocks.C.maxPoints} | ${blocks.C.scorePercent}% | ${blocks.C.verifiedInCodeCount} | ${blocks.C.declaredPolicyCount} | ${blocks.C.unscoredCount} |`,
    `| **Total** | **${totals.earnedPoints}** | **${totals.maxPoints}** | **${totals.scorePercent}%** | **${totals.verifiedInCodeCount}** | **${totals.declaredPolicyCount}** | **${totals.unscoredCount}** |`,
    '',
    '## 33-Control Evidence Ledger',
    '',
    '| ID | Block | Score | Provenance | Control | Reference | Notes / Evidence |',
    '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
  ];

  for (const row of evaluation.rows) {
    const scoreStr = row.score === null ? 'Unscored' : `${row.score} / 2`;
    lines.push(
      `| **${row.id}** | ${row.blockTitle} | ${scoreStr} | \`${row.provenance}\` | ${row.control} | ${row.reference} | ${row.notes} |`,
    );
  }

  lines.push(
    '',
    '---',
    'Generated locally by `@crxo/cli` (`npx @crxo/cli audit --scorecard-2027`, zero source code uploaded). Full specification: `https://crxo.com/scorecard-2027`.',
    '',
  );

  return lines.join('\n');
}

export function renderScorecard2027Csv(evaluation: Scorecard2027Evaluation): string {
  const header = ['ID', 'Block', 'Control', 'Reference', 'Score', 'Provenance', 'Notes / evidence'];
  const rows = evaluation.rows.map((row) => [
    row.id,
    row.blockTitle,
    row.control,
    row.reference,
    row.score === null ? '' : String(row.score),
    row.provenance,
    row.notes,
  ]);

  return (
    [header, ...rows].map((cols) => cols.map(escapeCsvCell).join(',')).join('\n') + '\n'
  );
}
