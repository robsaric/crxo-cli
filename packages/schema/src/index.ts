import { z } from 'zod';

import { hasAiEvidence } from './evidence';
export { hasAiEvidence, AI_SDK_SIGNATURES } from './evidence';
export * from './rules-catalog';
export * from './caiq-baseline';
export * from './scorecard-2027';

const SafeRelativePathSchema = z
  .string()
  .min(1)
  .max(240)
  .refine((value) => !value.includes('\n') && !value.includes('\r'), {
    message: 'Evidence file entries must be single-line relative file paths only, never source code.',
  });

export const RuleSeveritySchema = z.enum(['blocker', 'warning', 'pass', 'info']);

export const CrxoRuleFindingSchema = z
  .object({
    ruleId: z.string().regex(/^CRXO-\d{3}$/),
    title: z.string().min(1).max(160),
    caiqControlId: z.string().min(1).max(64),
    severity: RuleSeveritySchema,
    passed: z.boolean(),
    evidenceFiles: z.array(SafeRelativePathSchema).max(50),
    summary: z.string().min(1).max(600),
    remediation: z.string().max(600).optional(),
  })
  .strict();

export const DetectedSubprocessorSchema = z
  .object({
    name: z.string().min(1).max(120),
    category: z.enum([
      'llm_provider',
      'vector_store',
      'database_auth',
      'llm_observability',
      'cloud_hosting',
      'mcp_external',
    ]),
    packageOrEndpoint: z.string().min(1).max(200),
    declaredRegion: z.string().max(80).default('Unspecified'),
    zeroDataRetentionVerified: z.boolean(),
    trainingOptOutVerified: z.boolean(),
  })
  .strict();

export const DetectedMcpServerSchema = z
  .object({
    serverName: z.string().min(1).max(120),
    configFile: SafeRelativePathSchema,
    transport: z.enum(['stdio', 'sse', 'streamable-http', 'unknown']),
    commandOrUrl: z.string().min(1).max(300),
    versionPinned: z.boolean(),
    autoApproveEnabled: z.boolean(),
    envVarsReferenced: z.array(z.string().regex(/^[A-Z0-9_.-]{1,80}$/i)).max(40),
  })
  .strict();

export const CaiqBaselineAnswerSchema = z
  .object({
    questionId: z.string().min(1).max(40),
    domain: z.string().min(1).max(120),
    question: z.string().min(1).max(500),
    answer: z.string().min(1).max(1200),
    // NEEDS_OWNER_INPUT is written from CLI 0.4.3; earlier reports use NEEDS_REMEDIATION for those rows.
    status: z.enum(['VERIFIED_IN_CODE', 'DECLARED_POLICY', 'NEEDS_REMEDIATION', 'NEEDS_OWNER_INPUT']),
    citations: z.array(z.string().max(260)).max(20),
  })
  .strict();

export const FullCommitSchema = z.string().regex(/^(?!0{40}$)[0-9a-f]{40}$/);
const Sha256Schema = z.string().regex(/^[a-f0-9]{64}$/);

export const CommitReceiptPayloadSchema = z.object({
  version: z.literal(1),
  receiptId: z.string().regex(/^[a-z0-9][a-z0-9-]{0,79}$/),
  issuer: z.literal('CRXO local first-party rehearsal'),
  keyId: Sha256Schema,
  organization: z.string().min(1).max(160),
  repository: z.string().min(3).max(200),
  commit: FullCommitSchema,
  tree: FullCommitSchema,
  bomSha256: Sha256Schema,
  scannerVersion: z.string().min(1),
  scannerSha256: Sha256Schema,
  procedures: z.array(z.string()).min(1),
  controls: z.array(z.object({
    rule: z.string().regex(/^CRXO-\d{3}$/),
    status: z.enum(['observed', 'declared', 'no_match', 'needs_review']),
    source: z.enum(['repo_verified', 'founder_attested']),
    citations: z.array(SafeRelativePathSchema),
  }).strict()).min(1),
  exceptions: z.array(z.object({
    rule: z.string().regex(/^CRXO-\d{3}$/), severity: RuleSeveritySchema, summary: z.string(),
  }).strict()),
  issuedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
}).strict();
export type CommitReceiptPayload = z.infer<typeof CommitReceiptPayloadSchema>;
export const SignedCommitReceiptSchema = z.object({
  payload: CommitReceiptPayloadSchema,
  signature: z.string().regex(/^[A-Za-z0-9+/]{86}==$/),
}).strict();
const ProvenanceSchema = z.discriminatedUnion('source', [
  z.object({ source: z.literal('git-commit'), tree: FullCommitSchema }).strict(),
  z.object({ source: z.literal('working-copy') }).strict(),
  z.object({ source: z.literal('supplier-submitted') }).strict(),
]);

// Existing clients and stored Passports use this representation internally.
const InternalManifestSchema = z
  .object({
    $schema: z.string().url().optional(),
    bomFormat: z.literal('CycloneDX'),
    specVersion: z.literal('1.7'),
    serialNumber: z.string().regex(/^urn:uuid:[0-9a-f-]{36}$/i),
    version: z.number().int().min(1).default(1),
    metadata: z
      .object({
        timestamp: z.string().datetime(),
        tools: z
          .object({
            components: z.array(
              z
                .object({
                  type: z.literal('application'),
                  name: z.literal('@crxo/cli'),
                  version: z.string().min(1).max(40),
                })
                .strict(),
            ),
          })
          .strict(),
        component: z
          .object({
            type: z.literal('application'),
            'bom-ref': z.string().min(1).max(160),
            name: z.string().min(1).max(160),
            version: z.string().max(40).optional(),
          })
          .strict(),
      })
      .strict(),
    components: z.array(
      z
        .object({
          type: z.enum(['machine-learning-model', 'library', 'application', 'data']),
          'bom-ref': z.string().min(1).max(200),
          name: z.string().min(1).max(160),
          version: z.string().max(80).optional(),
          publisher: z.string().max(120).optional(),
          purl: z.string().max(260).optional(),
          properties: z
            .array(
              z
                .object({
                  name: z.string().min(1).max(120),
                  value: z.string().max(300),
                })
                .strict(),
            )
            .optional(),
        })
        .strict(),
    ),
    crxo: z
      .object({
        schemaVersion: z.literal('1.0.0'),
        organizationName: z.string().min(1).max(160),
        projectSlug: z
          .string()
          .min(2)
          .max(60)
          .regex(/^[a-z0-9-]+$/),
        repoIdentifier: z.string().max(200).optional(),
        commitSha: z.string().min(7).max(40),
        provenance: ProvenanceSchema.optional(),
        branch: z.string().max(120).optional(),
        scannedAt: z.string().datetime(),
        snykAgentScanIngested: z.boolean().default(false),
        promptfooEvalIngested: z.boolean().default(false),
        postureSummary: z
          .object({
            readinessScore: z.number().int().min(0).max(100),
            blockersCount: z.number().int().min(0),
            warningsCount: z.number().int().min(0),
            passedCount: z.number().int().min(0),
            zeroPhiOrPiiLogsVerified: z.boolean(),
            allLlmProvidersTrainingOptOut: z.boolean(),
          })
          .strict(),
        subprocessors: z.array(DetectedSubprocessorSchema).max(100),
        mcpServers: z.array(DetectedMcpServerSchema).max(100),
        findings: z.array(CrxoRuleFindingSchema).max(50),
        caiqBaselineAnswers: z.array(CaiqBaselineAnswerSchema).max(50),
      })
      .strict(),
  })
  .strict();

const evidenceProperty = 'crxo:procurement:1';
const aiVerificationProperty = 'crxo:aiAssistantVerification:1';
const ProcurementPropSchema = z
  .object({ name: z.literal(evidenceProperty), value: z.string() })
  .strict();
const AiVerificationPropSchema = z
  .object({ name: z.literal(aiVerificationProperty), value: z.string() })
  .strict();

const ExportSchema = InternalManifestSchema.omit({ crxo: true }).extend({
  properties: z.union([
    z.tuple([ProcurementPropSchema]),
    z.tuple([ProcurementPropSchema, AiVerificationPropSchema]),
  ]),
});

export type AiTrustManifest = z.infer<typeof InternalManifestSchema>;

export function toCycloneDxBom(manifest: AiTrustManifest) {
  const parsed = CycloneDxAiBomSchema.parse(manifest);
  const { crxo, ...bom } = parsed;
  const scoped = hasAiEvidence(parsed);
  const aiAssistantVerification = {
    schemaVersion: '1.0.0',
    safeToEvaluate: scoped && crxo.provenance?.source === 'git-commit' && crxo.postureSummary.blockersCount === 0,
    scoreStatus: scoped ? 'configuration_checks' : 'insufficient_ai_evidence',
    sourceCodeUploaded: false,
    readinessScore: scoped ? crxo.postureSummary.readinessScore : null,
    blockersCount: crxo.postureSummary.blockersCount,
    warningsCount: crxo.postureSummary.warningsCount,
    trainingOptOutDeclared: crxo.postureSummary.allLlmProvidersTrainingOptOut,
    zeroPhiOrPiiLogsVerified: crxo.postureSummary.zeroPhiOrPiiLogsVerified,
    evidenceLabel: commitEvidenceLabel(parsed),
    projectSlug: crxo.projectSlug,
  };
  return {
    ...bom,
    properties: [
      { name: evidenceProperty, value: JSON.stringify(crxo) },
      { name: aiVerificationProperty, value: JSON.stringify(aiAssistantVerification) },
    ],
  };
}

export const CycloneDxAiBomSchema = z.union([
  InternalManifestSchema,
  ExportSchema.transform(({ properties, ...bom }, ctx) => {
    try {
      const parsed = InternalManifestSchema.shape.crxo.safeParse(JSON.parse(properties[0].value));
      if (parsed.success) return { ...bom, crxo: parsed.data };
      ctx.addIssue({ code: 'custom', message: 'Invalid CRXO procurement property.' });
      return z.NEVER;
    } catch {
      ctx.addIssue({ code: 'custom', message: 'Invalid JSON in CRXO procurement property.' });
      return z.NEVER;
    }
  }),
]).refine(manifest => manifest.crxo.provenance?.source !== 'git-commit' || FullCommitSchema.safeParse(manifest.crxo.commitSha).success, {
  path: ['crxo', 'commitSha'], message: 'Commit evidence requires a full Git commit ID.',
});

export function commitEvidenceLabel(manifest: AiTrustManifest) {
  const { provenance, commitSha, scannedAt } = manifest.crxo;
  const day = scannedAt.slice(0, 10);
  if (provenance?.source === 'supplier-submitted') return `Supplier-submitted evidence on ${day} (commit unverified)`;
  if (provenance?.source === 'git-commit' && FullCommitSchema.safeParse(commitSha).success) {
    return `Configuration Verified at Commit ${commitSha.slice(0, 7)} on ${day}`;
  }
  if (/^(?!0+$)[0-9a-f]{7,40}$/.test(commitSha) && !provenance) {
    return `Historical scan reports commit ${commitSha.slice(0, 7)} on ${day} (source unverified)`;
  }
  return `Working-copy or sample evidence on ${day} (commit unverified)`;
}

export const PreviewRefSourceSchema = z
  .string()
  .regex(
    /^[a-zA-Z0-9._:-]{1,64}$/,
    'refSource must be 1 to 64 safe ASCII identifier characters (letters, digits, ., _, :, -)',
  );

export const PreviewCreateRequestSchema = z
  .object({
    manifest: CycloneDxAiBomSchema,
    claimTokenHash: z.string().regex(/^[a-f0-9]{64}$/i, 'claimTokenHash must be a SHA-256 hex digest'),
    refSource: PreviewRefSourceSchema.optional(),
  })
  .strict();

export const QuestionnaireAnswerStatusSchema = z.enum([
  'VERIFIED_IN_CODE',
  'DECLARED_POLICY',
  'NEEDS_FOUNDER_INPUT',
  'BLOCKER_FOUND',
]);

export const QuestionnaireRowAnswerSchema = z
  .object({
    rowNumber: z.number().int().min(1),
    question: z.string().min(1).max(1500),
    controlDomain: z.string().min(1).max(120),
    evidenceSource: z.string().min(1).max(400),
    draftAnswer: z.string().min(1).max(2000),
    evidenceCommitSha: FullCommitSchema.optional(),
    answerStatus: QuestionnaireAnswerStatusSchema,
  })
  .strict();

export const QuestionnaireRedactedStubSchema = z
  .object({
    rowNumber: z.number().int().min(16),
    question: z.string().min(1).max(1500),
    controlDomain: z.string().min(1).max(120),
    locked: z.literal(true),
  })
  .strict();

export const DocumentRequestInputSchema = z
  .object({
    passportId: z.string().min(1).max(120),
    requesterName: z.string().min(2).max(120),
    requesterWorkEmail: z.string().email().max(200),
    requesterCompany: z.string().min(2).max(160),
    requestedArtifact: z.enum([
      'ciso_addendum',
      'full_ai_bom',
      'soc2_bridge',
      'zdr_subprocessor_packet',
    ]),
    ndaAccepted: z.literal(true),
  })
  .strict();

export type RuleSeverity = z.infer<typeof RuleSeveritySchema>;
export type CrxoRuleFinding = z.infer<typeof CrxoRuleFindingSchema>;
export type DetectedSubprocessor = z.infer<typeof DetectedSubprocessorSchema>;
export type DetectedMcpServer = z.infer<typeof DetectedMcpServerSchema>;
export type PreviewCreateRequest = z.infer<typeof PreviewCreateRequestSchema>;
export type QuestionnaireAnswerStatus = z.infer<typeof QuestionnaireAnswerStatusSchema>;
export type QuestionnaireRowAnswer = z.infer<typeof QuestionnaireRowAnswerSchema>;
export type QuestionnaireRedactedStub = z.infer<typeof QuestionnaireRedactedStubSchema>;
export type DocumentRequestInput = z.infer<typeof DocumentRequestInputSchema>;
