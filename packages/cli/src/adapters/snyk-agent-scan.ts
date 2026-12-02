import fs from 'node:fs';
import path from 'node:path';
import type { SnykAgentScanSummary } from '../scanner/types';

interface UnknownRecord {
  [key: string]: unknown;
}

function asRecord(value: unknown): UnknownRecord | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as UnknownRecord)
    : null;
}

/**
 * Ingests optional JSON output from `snyk/agent-scan` as supporting technical evidence.
 * Never transmits raw payloads or secrets; summarizes only server counts and sanitized issue totals.
 */
export function parseSnykAgentScanFile(filePath: string, committedText?: string): SnykAgentScanSummary {
  const resolved = path.resolve(filePath);
  const raw = committedText ?? fs.readFileSync(resolved, 'utf8');
  const parsed: unknown = JSON.parse(raw);

  let scannedServers = 0;
  let issueCount = 0;
  let criticalOrHighCount = 0;
  const summaryLines: string[] = [];

  const inspectIssueList = (issues: unknown[], label: string) => {
    for (const item of issues) {
      const rec = asRecord(item);
      if (!rec) continue;
      issueCount += 1;
      const severity = String(rec.severity ?? rec.level ?? 'medium').toLowerCase();
      if (severity === 'critical' || severity === 'high' || severity === 'error') {
        criticalOrHighCount += 1;
      }
      const code = String(rec.code ?? rec.id ?? rec.ruleId ?? 'SNYK-AGENT');
      summaryLines.push(`${label}: ${code} (${severity})`);
    }
  };

  if (Array.isArray(parsed)) {
    inspectIssueList(parsed, 'snyk-agent-scan');
  } else {
    const root = asRecord(parsed);
    if (root) {
      if (Array.isArray(root.issues)) {
        inspectIssueList(root.issues, 'snyk-agent-scan');
      }
      if (Array.isArray(root.results)) {
        for (const entry of root.results) {
          const rec = asRecord(entry);
          if (!rec) continue;
          if (Array.isArray(rec.servers)) {
            scannedServers += rec.servers.length;
          }
          if (Array.isArray(rec.issues)) {
            inspectIssueList(rec.issues, String(rec.path ?? 'agent-config'));
          }
        }
      }
      // Handle map-shaped output keyed by config path (common in mcp-scan / snyk agent-scan)
      for (const [key, val] of Object.entries(root)) {
        if (key === 'issues' || key === 'results') continue;
        const rec = asRecord(val);
        if (!rec) continue;
        if (Array.isArray(rec.servers)) {
          scannedServers += rec.servers.length;
        }
        if (Array.isArray(rec.issues)) {
          inspectIssueList(rec.issues, path.basename(key));
        }
      }
    }
  }

  return {
    ingested: true,
    sourceFile: path.basename(resolved),
    scannedServers,
    issueCount,
    criticalOrHighCount,
    summaryLines: summaryLines.slice(0, 20),
  };
}
