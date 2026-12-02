import fs from 'node:fs';
import path from 'node:path';
import type { ExternalSarifSummary } from '../scanner/types';

interface UnknownRecord {
  [key: string]: unknown;
}

function asRecord(value: unknown): UnknownRecord | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as UnknownRecord)
    : null;
}

/**
 * Ingests optional OASIS SARIF 2.1.0 output from external security scanners
 * (Anthropic Claude Security plugin, GitHub CodeQL, Semgrep, Snyk, Trivy).
 * Strictly strips raw source snippets, messages, and file contents; retains only
 * tool names, aggregate severity counts, and sanitized rule IDs.
 */
export function parseSarifReportFile(
  filePath: string,
  committedText?: string,
): ExternalSarifSummary {
  const resolved = path.resolve(filePath);
  const raw = committedText ?? fs.readFileSync(resolved, 'utf8');
  const parsed: unknown = JSON.parse(raw);

  const root = asRecord(parsed);
  if (!root || !Array.isArray(root.runs)) {
    throw new Error(`Invalid SARIF 2.1.0 file (${path.basename(resolved)}): missing "runs" array.`);
  }

  const toolNames = new Set<string>();
  let totalResults = 0;
  let errorCount = 0;
  let warningCount = 0;
  let noteCount = 0;
  const summaryLines: string[] = [];

  for (const runEntry of root.runs) {
    const run = asRecord(runEntry);
    if (!run) continue;

    const tool = asRecord(run.tool);
    const driver = asRecord(tool?.driver);
    const driverName =
      typeof driver?.name === 'string' && driver.name.trim()
        ? driver.name.trim().slice(0, 64)
        : 'SARIF Scanner';
    toolNames.add(driverName);

    const results = Array.isArray(run.results) ? run.results : [];
    for (const resultEntry of results) {
      const result = asRecord(resultEntry);
      if (!result) continue;

      totalResults += 1;
      const level = String(result.level ?? 'warning').toLowerCase();
      if (level === 'error') {
        errorCount += 1;
      } else if (level === 'note' || level === 'none') {
        noteCount += 1;
      } else {
        warningCount += 1;
      }

      const ruleId =
        typeof result.ruleId === 'string' && result.ruleId.trim()
          ? result.ruleId.trim().slice(0, 64)
          : 'SARIF-FINDING';
      if (summaryLines.length < 20) {
        summaryLines.push(`${driverName}: ${ruleId} (${level})`);
      }
    }
  }

  return {
    ingested: true,
    sourceFile: path.basename(resolved),
    toolNames: Array.from(toolNames).slice(0, 8),
    totalResults,
    errorCount,
    warningCount,
    noteCount,
    summaryLines,
  };
}
