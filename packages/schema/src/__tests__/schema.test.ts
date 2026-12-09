import { describe, expect, it } from 'vitest';
import { Spec, Validation } from '@cyclonedx/cyclonedx-library';
import { existsSync, readFileSync } from 'node:fs';
import {
  CRXO_RULES_CATALOG,
  CSA_AI_CAIQ_V1_1_BASELINE,
  CycloneDxAiBomSchema,
  PreviewCreateRequestSchema,
  SCORECARD_2027_CATALOG,
  evaluateScorecard2027,
  toCycloneDxBom,
  buildCaiqBaselineAnswers,
} from '../index';

describe('CAIQ baseline answer status', () => {
  function findingsWith(failed: string[]) {
    return CRXO_RULES_CATALOG.map((r) => ({
      ruleId: r.ruleId,
      title: r.title,
      caiqControlId: r.caiqControlId,
      severity: failed.includes(r.ruleId) ? ('warning' as const) : ('pass' as const),
      passed: !failed.includes(r.ruleId),
      evidenceFiles: ['package.json'],
      summary: `${r.title} checked.`,
    }));
  }
  const build = (failed: string[]) =>
    buildCaiqBaselineAnswers({ findings: findingsWith(failed), subprocessors: [], mcpServers: [], commitSha: '1a2b3c4d5e6f7a8b' });

  it('files a row with no failed mapped check as needing owner input', () => {
    // CAIQ-AI-21 is policy only, with no mapped checks.
    const row = build([]).find((a) => a.questionId === 'CAIQ-AI-21');
    expect(row?.status).toBe('NEEDS_OWNER_INPUT');
    expect(row?.answer).toBe('Needs owner input. The available evidence does not establish this answer.');
  });

  it('keeps needs remediation for a row whose mapped check failed', () => {
    // CAIQ-AI-03 maps to CRXO-003 only.
    const row = build(['CRXO-003']).find((a) => a.questionId === 'CAIQ-AI-03');
    expect(row?.status).toBe('NEEDS_REMEDIATION');
    expect(row?.answer).toBe('Review CRXO-003 and confirm the answer with the owner.');
  });

  it('never files needs remediation when every mapped check passed', () => {
    expect(build([]).some((a) => a.status === 'NEEDS_REMEDIATION')).toBe(false);
  });
});

function buildValidManifest() {
  const findings = CRXO_RULES_CATALOG.map((r) => ({
    ruleId: r.ruleId,
    title: r.title,
    caiqControlId: r.caiqControlId,
    severity: 'pass' as const,
    passed: true,
    evidenceFiles: ['package.json'],
    summary: `${r.title} verified.`,
  }));

  const caiqBaselineAnswers = buildCaiqBaselineAnswers({
    findings,
    subprocessors: [],
    mcpServers: [],
    commitSha: '1a2b3c4d5e6f7a8b',
    hasDeclaredPolicies: true,
  });

  return {
    bomFormat: 'CycloneDX' as const,
    specVersion: '1.7' as const,
    serialNumber: 'urn:uuid:11111111-2222-4333-8444-555555555555',
    version: 1,
    metadata: {
      timestamp: '2026-11-26T00:00:00.000Z',
      tools: {
        components: [
          {
            type: 'application' as const,
            name: '@crxo/cli' as const,
            version: '0.1.0',
          },
        ],
      },
      component: {
        type: 'application' as const,
        'bom-ref': 'app:crxo-demo',
        name: 'crxo-demo',
        version: '0.1.0',
      },
    },
    components: [],
    crxo: {
      schemaVersion: '1.0.0' as const,
      organizationName: 'CRXO Demo Inc.',
      projectSlug: 'crxo-demo',
      commitSha: '1a2b3c4d5e6f7a8b',
      scannedAt: '2026-11-26T00:00:00.000Z',
      snykAgentScanIngested: false,
      postureSummary: {
        readinessScore: 100,
        blockersCount: 0,
        warningsCount: 0,
        passedCount: findings.length,
        zeroPhiOrPiiLogsVerified: true,
        allLlmProvidersTrainingOptOut: true,
      },
      subprocessors: [],
      mcpServers: [],
      findings,
      caiqBaselineAnswers,
    },
  };
}

describe('@crxo/schema', () => {
  it.each(['caretrics-ai-trust.json', 'crxo-self-ai-trust.json'])(
    'exports legacy %s losslessly and passes the official CycloneDX 1.7 schema', async (name) => {
      const fixture = new URL('../../../../apps/web/supabase/seed/' + name, import.meta.url);
      const validator = new Validation.JsonValidator(Spec.Version.v1dot7);
      if (!existsSync(fixture)) {
        const synthetic = CycloneDxAiBomSchema.parse(buildValidManifest());
        const exported = toCycloneDxBom(synthetic);
        expect(await validator.validate(JSON.stringify(exported))).toBeNull();
        expect(await validator.validate(JSON.stringify(synthetic))).not.toBeNull();
        return;
      }
      const raw = readFileSync(fixture, 'utf8');
      const internal = CycloneDxAiBomSchema.parse(JSON.parse(raw));
      const exported = toCycloneDxBom(internal);
      expect(await validator.validate(raw)).toBeNull();
      expect(CycloneDxAiBomSchema.parse(internal)).toEqual(internal);
      expect(await validator.validate(JSON.stringify(exported))).toBeNull();
      expect(await validator.validate(JSON.stringify(internal))).not.toBeNull();
      expect(CycloneDxAiBomSchema.parse(exported)).toEqual(internal);
      const invalid = { ...exported, properties: [{ ...exported.properties[0], value: '{"unknown":true}' }] };
      expect(CycloneDxAiBomSchema.safeParse(invalid).success).toBe(false);
    },
  );
  it('contains all 26 CRXO rules with AICM v1.1 and OWASP 2026 alignment', () => {
    expect(CRXO_RULES_CATALOG).toHaveLength(26);
    const rule16 = CRXO_RULES_CATALOG.find((r) => r.ruleId === 'CRXO-016');
    expect(rule16?.caiqControlId).toBe('I&S-02 (legacy IVS-02)');
    const rule21 = CRXO_RULES_CATALOG.find((r) => r.ruleId === 'CRXO-021');
    expect(rule21?.defaultFailSeverity).toBe('blocker');
    const rule25 = CRXO_RULES_CATALOG.find((r) => r.ruleId === 'CRXO-025');
    expect(rule25?.caiqControlId).toBe('AIS-12');
    const rule26 = CRXO_RULES_CATALOG.find((r) => r.ruleId === 'CRXO-026');
    expect(rule26?.defaultFailSeverity).toBe('blocker');
    expect(rule26?.caiqControlId).toBe('MCP-05');
  });

  it('evaluates all 33 AI Security Scorecard 2027 controls without fabricating non-code policy scores', () => {
    expect(SCORECARD_2027_CATALOG).toHaveLength(33);
    const manifest = CycloneDxAiBomSchema.parse(buildValidManifest());
    manifest.crxo.promptfooEvalIngested = true;

    const evaluated = evaluateScorecard2027(manifest);
    expect(evaluated.rows).toHaveLength(33);
    expect(evaluated.totals.maxPoints).toBe(66);
    expect(evaluated.blocks.A.verifiedInCodeCount).toBe(0);
    expect(evaluated.blocks.A.unscoredCount).toBe(15); // No AI components in this fixture
    expect(evaluated.blocks.B.unscoredCount).toBe(10); // Zero fabricated corporate HR/MFA claims

    const withDeclared = evaluateScorecard2027(manifest, {
      A2: { score: 2, evidenceNote: 'Okta SSO + Cloudflare DLP enforced' },
      B1: { score: 2, evidenceNote: 'YubiKey FIDO2 enforced on admins and finance' },
      C1: { score: 2, evidenceNote: 'Internal engineering copilot only; zero consumer decisions' },
    });
    expect(withDeclared.blocks.A.earnedPoints).toBe(2);
    expect(withDeclared.blocks.A.unscoredCount).toBe(14);
    const rowB1 = withDeclared.rows.find((r) => r.id === 'B1');
    expect(rowB1?.provenance).toBe('DECLARED_POLICY');
    expect(rowB1?.score).toBe(2);
  });

  it('contains 25 CSA AI-CAIQ v1.1 baseline questions with I&S-02 alignment', () => {
    expect(CSA_AI_CAIQ_V1_1_BASELINE).toHaveLength(25);
    const uniqueIds = new Set(CSA_AI_CAIQ_V1_1_BASELINE.map((q) => q.questionId));
    expect(uniqueIds.size).toBe(25);
    const q15 = CSA_AI_CAIQ_V1_1_BASELINE.find((q) => q.questionId === 'CAIQ-AI-15');
    expect(q15?.aicmControlId).toBe('I&S-02');
  });

  it('validates a compliant CycloneDX 1.7 AI-BOM manifest including $schema', () => {
    const manifest = {
      $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
      ...buildValidManifest(),
    };
    const parsed = CycloneDxAiBomSchema.safeParse(manifest);
    expect(parsed.success).toBe(true);
  });

  it('accepts stored CAIQ rows filed as needs remediation and new rows filed as needs owner input', () => {
    const withStatus = (status: string) => {
      const manifest = JSON.parse(JSON.stringify(buildValidManifest()));
      manifest.crxo.caiqBaselineAnswers[0].status = status;
      return CycloneDxAiBomSchema.safeParse(manifest).success;
    };
    expect(withStatus('NEEDS_REMEDIATION')).toBe(true);
    expect(withStatus('NEEDS_OWNER_INPUT')).toBe(true);
    expect(withStatus('UNKNOWN')).toBe(false);
  });

  it('rejects unexpected keys or raw file contents (Zero Source-Code Upload invariant)', () => {
    const manifest = buildValidManifest();
    const withUnexpected = {
      ...manifest,
      rawSourceCode: 'const secret = process.env.OPENAI_API_KEY;',
    };
    expect(CycloneDxAiBomSchema.safeParse(withUnexpected).success).toBe(false);

    const withMultilineEvidence = JSON.parse(JSON.stringify(manifest)) as ReturnType<
      typeof buildValidManifest
    >;
    withMultilineEvidence.crxo.findings[0]!.evidenceFiles = ['line1\nline2'];
    expect(CycloneDxAiBomSchema.safeParse(withMultilineEvidence).success).toBe(false);
  });

  it('validates PreviewCreateRequestSchema strictly including optional refSource', () => {
    const valid = PreviewCreateRequestSchema.safeParse({
      manifest: buildValidManifest(),
      claimTokenHash: 'a'.repeat(64),
      refSource: 'buyer-mcp:acme',
    });
    expect(valid.success).toBe(true);

    const invalidRef = PreviewCreateRequestSchema.safeParse({
      manifest: buildValidManifest(),
      claimTokenHash: 'a'.repeat(64),
      refSource: 'https://evil.com/leak?token=123',
    });
    expect(invalidRef.success).toBe(false);
  });
});
