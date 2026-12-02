import fs from 'node:fs';
import path from 'node:path';
import type { PromptfooEvalSummary } from '../scanner/types';

interface UnknownRecord {
  [key: string]: unknown;
}

function asRecord(value: unknown): UnknownRecord | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as UnknownRecord)
    : null;
}

function sanitizeIdentifier(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 80) return null;
  if (!/^[a-zA-Z0-9_:./-]+$/.test(trimmed)) return null;
  return trimmed;
}

/**
 * Ingests optional JSON output from Promptfoo (`promptfoo eval -o results.json` or redteam output).
 * Never ingests raw prompts, model completions, or test variables - only aggregate pass/fail counts
 * and sanitized plugin/metric identifiers.
 */
export function parsePromptfooEvalFile(filePath: string, committedText?: string): PromptfooEvalSummary {
  const resolved = path.resolve(filePath);
  const raw = committedText ?? fs.readFileSync(resolved, 'utf8');
  const parsed: unknown = JSON.parse(raw);
  const root = asRecord(parsed);

  let passedCount = 0;
  let failedCount = 0;
  const pluginSet = new Set<string>();

  if (root) {
    const resultsContainer = asRecord(root.results) ?? root;
    const stats = asRecord(resultsContainer.stats);

    const rowArray = Array.isArray(resultsContainer.results)
      ? resultsContainer.results
      : Array.isArray(root.results)
        ? root.results
        : null;

    if (rowArray) {
      for (const item of rowArray) {
        const row = asRecord(item);
        if (!row) continue;

        if (row.success === true) {
          passedCount += 1;
        } else if (row.success === false) {
          failedCount += 1;
        } else {
          const grading = asRecord(row.gradingResult);
          if (grading?.pass === true) passedCount += 1;
          else if (grading?.pass === false) failedCount += 1;
        }

        const metadata = asRecord(row.metadata);
        const pluginId = sanitizeIdentifier(metadata?.pluginId ?? row.pluginId);
        if (pluginId) pluginSet.add(pluginId);

        const namedScores = asRecord(row.namedScores);
        if (namedScores) {
          for (const key of Object.keys(namedScores)) {
            const safeKey = sanitizeIdentifier(key);
            if (safeKey) pluginSet.add(safeKey);
          }
        }
      }
    } else if (stats) {
      passedCount = Number(stats.successes ?? 0);
      failedCount = Number(stats.failures ?? 0) + Number(stats.errors ?? 0);
    }
  }

  const totalTests = passedCount + failedCount;

  return {
    ingested: true,
    sourceFile: path.basename(resolved),
    totalTests,
    passedCount,
    failedCount,
    pluginIds: Array.from(pluginSet).slice(0, 20),
  };
}
