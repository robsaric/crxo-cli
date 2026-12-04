import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseSarifReportFile } from '../adapters/sarif';
import { runDeterministicAudit, toSarifLog } from '../scanner';
import { CLI_VERSION } from '../scanner/bom';

describe('SARIF 2.1.0 interoperability (--sarif & --with-sarif)', () => {
  it('exports valid OASIS SARIF 2.1.0 findings with relative paths and zero source snippets', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-sarif-export-'));
    fs.writeFileSync(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: 'sarif-demo', dependencies: { openai: '^4.70.0' } }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmp, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          postgres: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-postgres'] },
        },
      }),
      'utf8',
    );

    const audit = runDeterministicAudit({ cwd: tmp });
    const sarif = toSarifLog(audit.manifest, CLI_VERSION);

    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.runs).toHaveLength(1);
    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe('CRXO');
    expect(run.tool.driver.semanticVersion).toBe(CLI_VERSION);
    expect(run.tool.driver.rules).toHaveLength(26);

    const mcpResult = run.results.find((r) => r.ruleId === 'CRXO-007');
    expect(mcpResult).toBeDefined();
    expect(mcpResult?.level).toBe('error');
    expect(mcpResult?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('.mcp.json');
    expect(JSON.stringify(sarif)).not.toContain('snippet');

    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('ingests external SARIF 2.1.0 (e.g. Claude Security / CodeQL) while stripping source code snippets', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-sarif-ingest-'));
    fs.writeFileSync(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: 'sarif-ingest-demo', dependencies: { '@anthropic-ai/sdk': '^0.39.0' } }),
      'utf8',
    );

    const sampleSarifPath = path.join(tmp, 'claude-security.sarif');
    fs.writeFileSync(
      sampleSarifPath,
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'Claude Security' } },
            results: [
              {
                ruleId: 'CLAUDE-SEC-001',
                level: 'warning',
                message: { text: 'SECRET_TOKEN_SHOULD_NOT_LEAK_INTO_MANIFEST' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/auth.ts' },
                      region: { snippet: { text: 'const apiKey = "sk-live-secret-never-export";' } },
                    },
                  },
                ],
              },
            ],
          },
          {
            tool: { driver: { name: 'CodeQL' } },
            results: [],
          },
        ],
      }),
      'utf8',
    );

    const parsed = parseSarifReportFile(sampleSarifPath);
    expect(parsed.ingested).toBe(true);
    expect(parsed.toolNames).toEqual(['Claude Security', 'CodeQL']);
    expect(parsed.totalResults).toBe(1);
    expect(parsed.errorCount).toBe(0);
    expect(parsed.warningCount).toBe(1);

    const audit = runDeterministicAudit({ cwd: tmp, withSarifPath: sampleSarifPath });
    const serialized = JSON.stringify(audit.manifest);
    expect(serialized).toContain('sarif-security-triage');
    expect(serialized).toContain('Claude Security');
    expect(serialized).not.toContain('sk-live-secret-never-export');
    expect(serialized).not.toContain('SECRET_TOKEN_SHOULD_NOT_LEAK_INTO_MANIFEST');

    fs.rmSync(tmp, { recursive: true, force: true });
  });
});
