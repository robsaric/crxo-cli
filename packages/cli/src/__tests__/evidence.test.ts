import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { evaluateScorecard2027, hasAiEvidence, toCycloneDxBom } from '@crxo/schema';
import { executeAuditCommand } from '../commands/audit';
import { runInitFiles } from '../commands/init';
import { diffAiTrustManifests, renderAiTrustMarkdown, runDeterministicAudit } from '../scanner';

const dirs: string[] = [];
function fixture() {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-scope-'));
  dirs.push(cwd);
  fs.writeFileSync(path.join(cwd, 'package.json'), '{}');
  fs.writeFileSync(path.join(cwd, 'package-lock.json'), '{"lockfileVersion":3}');
  fs.writeFileSync(path.join(cwd, '.gitignore'), '.env\n.env.*\n');
  fs.mkdirSync(path.join(cwd, 'public/.well-known'), { recursive: true });
  fs.writeFileSync(path.join(cwd, 'public/.well-known/security.txt'), 'Contact: mailto:test@example.invalid');
  runInitFiles({ cwd, ci: false, force: false });
  return cwd;
}

afterEach(() => {
  vi.restoreAllMocks();
  for (const cwd of dirs.splice(0)) fs.rmSync(cwd, { recursive: true, force: true });
});

describe('scope and policy evidence', () => {
  it('withholds a rating on a scaffold even with the old generated policy defaults', () => {
    const cwd = fixture();
    const config = path.join(cwd, 'crxo.config.json');
    const initial = JSON.parse(fs.readFileSync(config, 'utf8'));
    expect(initial.dataResidency).toBeUndefined();
    expect(initial.llmPolicies).toBeUndefined();
    expect(initial.dataDisposal).toBeUndefined();
    fs.writeFileSync(config, JSON.stringify({
      ...initial,
      dataResidency: { primaryRegion: 'us-east-1' },
      dataDisposal: { customerDeletionSlaDays: 30 },
      llmPolicies: { zeroDataRetention: true, trainingOptOut: true },
    }));
    const { manifest } = runDeterministicAudit({ cwd });
    expect(hasAiEvidence(manifest)).toBe(false);
    expect(manifest.crxo.postureSummary.readinessScore).toBe(0);
    expect(renderAiTrustMarkdown(manifest)).toMatch(/Unavailable: no supported AI SDK, model or MCP server found/);
    const projection = JSON.parse(toCycloneDxBom(manifest).properties[1]!.value);
    expect(projection).toMatchObject({
      scoreStatus: 'insufficient_ai_evidence', readinessScore: null, safeToEvaluate: false,
    });
    expect(evaluateScorecard2027(manifest).totals.verifiedInCodeCount).toBe(0);
    const stdout = vi.spyOn(process.stdout, 'write').mockReturnValue(true);
    executeAuditCommand({ cwd, json: false, writeOutputs: false });
    const output = stdout.mock.calls.flat().join('');
    expect(output).toMatch(/Score unavailable. No supported AI SDK, model or MCP server found/);
    expect(output).not.toMatch(/ENTERPRISE-READY|100\/100|cli preview/);
  });

  it('distinguishes declared terms, contradictory code and independent verification', () => {
    const cwd = fixture();
    fs.writeFileSync(path.join(cwd, 'package.json'), JSON.stringify({ dependencies: { openai: '^6' } }));
    fs.writeFileSync(path.join(cwd, 'app.ts'), 'client.responses.create({store: true}); client.responses.create({store: false});');
    const initial = runDeterministicAudit({ cwd }).manifest;
    expect(hasAiEvidence(initial)).toBe(true);
    // Public reports remove SDK file paths. Keep the same scope decision.
    const redacted = structuredClone(initial);
    redacted.components.forEach(component => { delete component.properties; });
    expect(hasAiEvidence(redacted)).toBe(true);
    redacted.components[0]!.name = 'unrelated-library';
    expect(hasAiEvidence(redacted)).toBe(false);
    expect(initial.crxo.caiqBaselineAnswers.some(row => row.status === 'DECLARED_POLICY')).toBe(false);
    fs.writeFileSync(path.join(cwd, 'crxo.config.json'), JSON.stringify({
      llmPolicies: { zeroDataRetention: true, trainingOptOut: true },
    }));
    const { crxo } = runDeterministicAudit({ cwd }).manifest;
    expect(crxo.findings.find(f => f.ruleId === 'CRXO-003')?.passed).toBe(false);
    expect(crxo.postureSummary.allLlmProvidersTrainingOptOut).toBe(false);
    expect(crxo.postureSummary.zeroPhiOrPiiLogsVerified).toBe(false);
    expect(crxo.subprocessors[0]).toMatchObject({ zeroDataRetentionVerified: false, trainingOptOutVerified: false });
    expect(crxo.caiqBaselineAnswers.find(q => q.questionId === 'CAIQ-AI-03')?.status).toBe('NEEDS_REMEDIATION');
    fs.writeFileSync(path.join(cwd, 'app.ts'), 'client.responses.create({store: false});');
    const updated = runDeterministicAudit({ cwd }).manifest;
    expect(updated.crxo.caiqBaselineAnswers.find(q => q.questionId === 'CAIQ-AI-03')?.status).toBe('DECLARED_POLICY');
  });

  it('flags declaration and MCP origin changes even when the scan verdict stays the same', () => {
    const cwd = fixture();
    const scan = (origin: string, declared?: boolean) => {
      fs.writeFileSync(path.join(cwd, 'crxo.config.json'), JSON.stringify({
        llmPolicies: { zeroDataRetention: declared, trainingOptOut: declared },
      }));
      fs.writeFileSync(path.join(cwd, 'mcp.json'), JSON.stringify({
        mcpServers: { tools: { url: `https://${origin}/sse?key=private-placeholder` } },
      }));
      return runDeterministicAudit({ cwd }).manifest;
    };
    const before = scan('first.example');
    const after = scan('second.example', true);
    const diff = diffAiTrustManifests(before, after);
    expect(diff.impactedCaiqControls).toEqual(expect.arrayContaining(['DSP-04', 'DSP-05', 'MCP-01']));
    expect(JSON.stringify(diff)).not.toContain('private-placeholder');
    const unchanged = diffAiTrustManifests(after, after);
    expect(unchanged.hasDrift).toBe(false);
    expect(unchanged.summary).not.toContain('All buyer claims remain current');
  });
});

describe('the AI-TRUST.md footer', () => {
  // Decided 2026-12-09: the free 15-row buyer questionnaire is no longer offered.
  it('says what preview returns and offers no buyer questionnaire', () => {
    const md = renderAiTrustMarkdown(runDeterministicAudit({ cwd: fixture() }).manifest);
    const footer = md.trimEnd().split('\n').at(-1)!;
    expect(footer).toContain('`npx @crxo/cli preview`');
    expect(footer).toContain('unlisted 48-hour score link');
    expect(footer).not.toMatch(/15-row|questionnaire/i);
  });
});
