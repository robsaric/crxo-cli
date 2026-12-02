import { CRXO_RULES_CATALOG, type AiTrustManifest } from '@crxo/schema';

export interface SarifLog {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json';
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        organization: string;
        informationUri: string;
        semanticVersion: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          helpUri: string;
          defaultConfiguration: { level: 'error' | 'warning' | 'note' };
          properties: {
            tags: string[];
          };
        }>;
      };
    };
    versionControlProvenance?: Array<{
      repositoryUri?: string;
      revisionId: string;
      branch?: string;
    }>;
    results: Array<{
      ruleId: string;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region?: { startLine: number };
        };
      }>;
      properties: {
        caiqControlId: string;
        crxoSeverity: string;
      };
    }>;
  }>;
}

function severityToSarifLevel(severity: string): 'error' | 'warning' | 'note' {
  if (severity === 'blocker') return 'error';
  if (severity === 'warning') return 'warning';
  return 'note';
}

function parseRelativeLocation(rawEvidence: string): { uri: string; startLine?: number } {
  const withoutNotes = rawEvidence.replace(/\s*\([^)]*\)\s*$/, '').trim();
  const cleaned = withoutNotes.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
  const lineMatch = cleaned.match(/^(.+?):(\d+)$/);
  if (lineMatch && lineMatch[1] && lineMatch[2]) {
    const startLine = Number.parseInt(lineMatch[2], 10);
    return {
      uri: lineMatch[1],
      ...(Number.isFinite(startLine) && startLine > 0 ? { startLine } : {}),
    };
  }
  return { uri: cleaned || 'crxo.config.json' };
}

/**
 * Serializes deterministic CRXO findings into OASIS SARIF 2.1.0 for native
 * interoperability with GitHub Code Scanning and Anthropic's Claude Security plugin.
 * Strictly emits relative file paths and deterministic rule remediation only (zero source snippets).
 */
export function toSarifLog(manifest: AiTrustManifest, cliVersion: string): SarifLog {
  const { crxo } = manifest;

  const rules = CRXO_RULES_CATALOG.map((rule) => ({
    id: rule.ruleId,
    name: rule.title.replace(/[^A-Za-z0-9]+/g, ''),
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    helpUri: 'https://crxo.com/cli',
    defaultConfiguration: {
      level: severityToSarifLevel(rule.defaultFailSeverity),
    },
    properties: {
      tags: [
        'security',
        'ai-governance',
        rule.caiqControlId,
        ...(rule.owaspAgenticRef ? [rule.owaspAgenticRef] : []),
      ],
    },
  }));

  const results = crxo.findings
    .filter((f) => !f.passed)
    .map((f) => {
      const targetFiles =
        f.evidenceFiles.length > 0 ? f.evidenceFiles.slice(0, 5) : ['crxo.config.json'];
      const locations = targetFiles.map((fileRef) => {
        const loc = parseRelativeLocation(fileRef);
        return {
          physicalLocation: {
            artifactLocation: { uri: loc.uri },
            ...(loc.startLine ? { region: { startLine: loc.startLine } } : {}),
          },
        };
      });

      const messageText = f.remediation
        ? `${f.summary} Remediation: ${f.remediation}`
        : f.summary;

      return {
        ruleId: f.ruleId,
        level: severityToSarifLevel(f.severity),
        message: { text: messageText },
        locations,
        properties: {
          caiqControlId: f.caiqControlId,
          crxoSeverity: f.severity,
        },
      };
    });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CRXO',
            organization: 'Togetheren Inc. d/b/a CRXO',
            informationUri: 'https://crxo.com/cli',
            semanticVersion: cliVersion,
            rules,
          },
        },
        ...(crxo.commitSha && crxo.commitSha !== '0000000'
          ? {
              versionControlProvenance: [
                {
                  ...(crxo.repoIdentifier ? { repositoryUri: crxo.repoIdentifier } : {}),
                  revisionId: crxo.commitSha,
                  ...(crxo.branch ? { branch: crxo.branch } : {}),
                },
              ],
            }
          : {}),
        results,
      },
    ],
  };
}
