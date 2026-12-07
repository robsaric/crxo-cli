import { hasAiEvidence } from './evidence';
import type { AiTrustManifest, CrxoRuleId } from './index';

export type Scorecard2027BlockId = 'A' | 'B' | 'C';

export type Scorecard2027Provenance =
  | 'VERIFIED_IN_CODE'
  | 'GAP_IN_CODE'
  | 'DECLARED_POLICY'
  | 'NEEDS_FOUNDER_INPUT';

export interface Scorecard2027ControlSpec {
  id: string;
  block: Scorecard2027BlockId;
  blockTitle: string;
  control: string;
  reference: string;
  verificationMode: 'code' | 'policy';
  mappedRules: readonly CrxoRuleId[];
}

export interface Governance2027Declaration {
  score: 0 | 1 | 2;
  evidenceNote: string;
}

export interface Scorecard2027EvaluatedRow {
  id: string;
  block: Scorecard2027BlockId;
  blockTitle: string;
  control: string;
  reference: string;
  score: 0 | 1 | 2 | null;
  maxScore: 2;
  provenance: Scorecard2027Provenance;
  mappedRules: readonly CrxoRuleId[];
  notes: string;
}

export interface Scorecard2027BlockSummary {
  block: Scorecard2027BlockId;
  blockTitle: string;
  earnedPoints: number;
  maxPoints: number;
  scorePercent: number;
  unscoredCount: number;
  verifiedInCodeCount: number;
  declaredPolicyCount: number;
  gapsCount: number;
}

export interface Scorecard2027Evaluation {
  framework: 'AI Security Scorecard 2027';
  organizationName: string;
  commitSha: string;
  scannedAt: string;
  rows: Scorecard2027EvaluatedRow[];
  blocks: {
    A: Scorecard2027BlockSummary;
    B: Scorecard2027BlockSummary;
    C: Scorecard2027BlockSummary;
  };
  totals: {
    earnedPoints: number;
    maxPoints: 66;
    scorePercent: number;
    unscoredCount: number;
    zerosToFixCount: number;
    verifiedInCodeCount: number;
    declaredPolicyCount: number;
  };
}

const BLOCK_A_TITLE = 'A. The AI you run';
const BLOCK_B_TITLE = 'B. AI-powered attacks on your people';
const BLOCK_C_TITLE = 'C. US AI requirements';

export const SCORECARD_2027_CATALOG: readonly Scorecard2027ControlSpec[] = [
  {
    id: 'A1',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'A live inventory lists every AI app, model, agent, plug-in, and MCP server in use, each with an owner and the data it touches.',
    reference: 'NIST AI 600-1 GV-1.6-001',
    verificationMode: 'code',
    mappedRules: ['CRXO-001', 'CRXO-002', 'CRXO-006', 'CRXO-013', 'CRXO-014'],
  },
  {
    id: 'A2',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'Employees reach AI through approved tools and company single sign-on (SSO) accounts, and data loss prevention (DLP) covers prompts and uploads.',
    reference: 'LLM02:2026',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'A3',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'Prompts and retrieved context carry only the fields the task needs, and regulated data is masked before it reaches an external model.',
    reference: 'LLM02:2026',
    verificationMode: 'code',
    mappedRules: ['CRXO-003', 'CRXO-004', 'CRXO-010', 'CRXO-012'],
  },
  {
    id: 'A4',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      "Retrieval checks the user's permission on every document inside the index query, with a separate index or scope per customer.",
    reference: 'LLM09:2026',
    verificationMode: 'code',
    mappedRules: ['CRXO-013', 'CRXO-015'],
  },
  {
    id: 'A5',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'Web pages, emails, files, and tool output are treated as untrusted input, and the design assumes a prompt injection will get through.',
    reference: 'LLM01:2026, MITRE ATLAS AML.T0051',
    verificationMode: 'code',
    mappedRules: ['CRXO-008', 'CRXO-021', 'CRXO-026'],
  },
  {
    id: 'A6',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'Model output is validated and encoded before it reaches a browser, a database, or a shell.',
    reference: 'LLM10:2026',
    verificationMode: 'code',
    mappedRules: ['CRXO-021'],
  },
  {
    id: 'A7',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'No credentials or secrets sit in system prompts, agent configuration, or agent memory.',
    reference: 'LLM08:2026 Hidden Context Exposure',
    verificationMode: 'code',
    mappedRules: ['CRXO-009', 'CRXO-010', 'CRXO-011'],
  },
  {
    id: 'A8',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'Every agent runs under its own identity with short-lived, task-scoped credentials, and authorization is enforced in code.',
    reference: 'ASI03, LLM03:2026',
    verificationMode: 'code',
    mappedRules: ['CRXO-023'],
  },
  {
    id: 'A9',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'High-impact, irreversible, or external actions wait for a person who sees the exact action before approving it.',
    reference: 'LLM03:2026, MCP specification',
    verificationMode: 'code',
    mappedRules: ['CRXO-008'],
  },
  {
    id: 'A10',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'Tools and MCP servers come from an allowlist, are pinned to a version, run in a sandbox, and get minimal scopes.',
    reference: 'ASI02, ASI04',
    verificationMode: 'code',
    mappedRules: ['CRXO-007', 'CRXO-008', 'CRXO-018', 'CRXO-022', 'CRXO-026'],
  },
  {
    id: 'A11',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'Prompts, outputs, tool calls, and agent actions are logged, sent to the security information and event management system (SIEM), and alerted on.',
    reference: 'NIST AI RMF MANAGE 4.1, MCP specification',
    verificationMode: 'code',
    mappedRules: ['CRXO-012', 'CRXO-024'],
  },
  {
    id: 'A12',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control: 'Rate limits and hard spending caps apply per key and per user.',
    reference: 'LLM06:2026 Unbounded Consumption',
    verificationMode: 'code',
    mappedRules: ['CRXO-017'],
  },
  {
    id: 'A13',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'AI vendors and models pass security due diligence, with contract terms on data use, model changes, and breach notice.',
    reference: 'LLM04:2026, NIST AI RMF GOVERN 6.1',
    verificationMode: 'code',
    mappedRules: ['CRXO-002', 'CRXO-003', 'CRXO-004', 'CRXO-005'],
  },
  {
    id: 'A14',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'An AI incident playbook includes a kill switch that revokes agent credentials and disables tools in one step.',
    reference: 'ASI10 Rogue Agents, NIST AI RMF MANAGE 2.4',
    verificationMode: 'code',
    mappedRules: ['CRXO-025'],
  },
  {
    id: 'A15',
    block: 'A',
    blockTitle: BLOCK_A_TITLE,
    control:
      'Each AI application and agent is tested by someone acting as an attacker before release, and again after any change to the model, prompt, tool, or data source.',
    reference: 'NIST AI 600-1 MS-2.7-007',
    verificationMode: 'code',
    mappedRules: ['CRXO-002', 'CRXO-007', 'CRXO-008', 'CRXO-021', 'CRXO-023'],
  },
  {
    id: 'B1',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'Phishing-resistant MFA (FIDO2 security keys or passkeys) covers administrators, finance, and the help desk first, then everyone.',
    reference: 'CISA',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B2',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control: 'Push-based MFA uses number matching until phishing-resistant MFA is everywhere.',
    reference: 'CISA',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B3',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'The help desk verifies identity before any password or MFA reset with a step a caller cannot fake, such as a callback to the number on file and manager approval for privileged accounts.',
    reference: 'UK NCSC, 2025',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B4',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'Payment and bank-detail changes need a callback to a number taken from your own records.',
    reference: 'FBI',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B5',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'Executives and finance staff share a verification phrase for urgent requests made by voice or video.',
    reference: 'FBI',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B6',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'Staff never share an MFA code by phone, text, or chat, and know the help desk will never ask for one.',
    reference: 'FBI',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B7',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'Remote hires pass identity checks at interview, onboarding, and during employment, with at least one live or in-person step.',
    reference: 'FBI, January 2025',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B8',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'Awareness training uses AI voice and video examples, and voice and text lures alongside email.',
    reference: 'FBI; Verizon DBIR 2026',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B9',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'MFA resets, new MFA devices, and new mailbox rules raise alerts that someone acts on at night and on weekends.',
    reference: 'CISA / FBI advisory AA23-320A',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'B10',
    block: 'B',
    blockTitle: BLOCK_B_TITLE,
    control:
      'Detection thresholds and correlation windows are tested against machine-speed activity as well as human-paced activity.',
    reference: 'Anthropic, November 2025',
    verificationMode: 'policy',
    mappedRules: ['CRXO-017'],
  },
  {
    id: 'C1',
    block: 'C',
    blockTitle: BLOCK_C_TITLE,
    control:
      'The AI inventory (A1) records, for each system, whether it makes or shapes decisions about consumers or employees.',
    reference: 'NIST GOVERN 1.6; CPPA; Colorado SB 26-189',
    verificationMode: 'code',
    mappedRules: ['CRXO-001', 'CRXO-006', 'CRXO-013'],
  },
  {
    id: 'C2',
    block: 'C',
    blockTitle: BLOCK_C_TITLE,
    control:
      'Each AI use that makes or shapes decisions about people has a documented risk assessment.',
    reference: 'CPPA regulations',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'C3',
    block: 'C',
    blockTitle: BLOCK_C_TITLE,
    control:
      'Every security test of an AI system (A15) is documented, with findings, fixes, and retest dates.',
    reference: 'NIST MEASURE 2.7',
    verificationMode: 'code',
    mappedRules: ['CRXO-019'],
  },
  {
    id: 'C4',
    block: 'C',
    blockTitle: BLOCK_C_TITLE,
    control:
      'The incident response plan covers AI incidents and names who decides materiality for an 8-K filing.',
    reference: 'NIST MANAGE 4.3; SEC Item 1.05',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'C5',
    block: 'C',
    blockTitle: BLOCK_C_TITLE,
    control:
      'Due-diligence results and contract terms for each AI vendor (A13) are on file and reviewed when the vendor changes its model.',
    reference: 'NIST GOVERN 6.1; NYDFS',
    verificationMode: 'code',
    mappedRules: ['CRXO-002', 'CRXO-003', 'CRXO-004'],
  },
  {
    id: 'C6',
    block: 'C',
    blockTitle: BLOCK_C_TITLE,
    control:
      'Customer-facing AI that makes significant decisions has a notice and a path to a human review.',
    reference: 'Colorado SB 26-189; CPPA',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'C7',
    block: 'C',
    blockTitle: BLOCK_C_TITLE,
    control: 'An independent cybersecurity audit is scheduled ahead of your CPPA deadline.',
    reference: 'CPPA regulations',
    verificationMode: 'policy',
    mappedRules: [],
  },
  {
    id: 'C8',
    block: 'C',
    blockTitle: BLOCK_C_TITLE,
    control: 'One named owner reviews state AI laws and the NIST framework revision every quarter.',
    reference: 'State requirements in this block',
    verificationMode: 'policy',
    mappedRules: [],
  },
];

export function evaluateScorecard2027(
  manifest: AiTrustManifest,
  governance2027?: Record<string, Governance2027Declaration>,
): Scorecard2027Evaluation {
  const { crxo, components } = manifest;
  const scoped = hasAiEvidence(manifest);
  const findingsById = new Map(crxo.findings.map((f) => [f.ruleId, f]));
  const shortCommit = crxo.commitSha.slice(0, 7);
  const scanDate = crxo.scannedAt.slice(0, 10);
  const hasSarifIngested = components.some((c) => c['bom-ref'] === 'evidence:sarif-security-triage');
  const hasAdversarialTesting =
    crxo.promptfooEvalIngested || crxo.snykAgentScanIngested || hasSarifIngested;

  const rows: Scorecard2027EvaluatedRow[] = SCORECARD_2027_CATALOG.map((spec) => {
    const declared = governance2027?.[spec.id];

    if (spec.verificationMode === 'policy' || (spec.id === 'C1' && declared)) {
      if (declared) {
        return {
          id: spec.id,
          block: spec.block,
          blockTitle: spec.blockTitle,
          control: spec.control,
          reference: spec.reference,
          score: declared.score,
          maxScore: 2,
          provenance: 'DECLARED_POLICY',
          mappedRules: spec.mappedRules,
          notes: `Founder-declared policy: ${declared.evidenceNote || 'Recorded in crxo.config.json'}`,
        };
      }
      return {
        id: spec.id,
        block: spec.block,
        blockTitle: spec.blockTitle,
        control: spec.control,
        reference: spec.reference,
        score: null,
        maxScore: 2,
        provenance: 'NEEDS_FOUNDER_INPUT',
        mappedRules: spec.mappedRules,
        notes:
          'Non-code organizational/legal control. Declare in crxo.config.json (governance2027) or complete during review.',
      };
    }

    // Code-verified evaluation
    const relevantFindings = spec.mappedRules
      .map((ruleId) => findingsById.get(ruleId))
      .filter((f): f is NonNullable<typeof f> => Boolean(f));

    const missingSupport = relevantFindings.length !== spec.mappedRules.length ||
      relevantFindings.some(f => f.evidenceFiles.length === 0 ||
        f.evidenceFiles.some(file => file.startsWith('crxo.config.json')));
    if (!scoped || (missingSupport && !relevantFindings.some(f => !f.passed))) {
      return {
        id: spec.id, block: spec.block, blockTitle: spec.blockTitle,
        control: spec.control, reference: spec.reference, mappedRules: spec.mappedRules,
        score: null, maxScore: 2, provenance: 'NEEDS_FOUNDER_INPUT',
        notes: scoped ? `Confirm coverage for ${spec.mappedRules.join(', ')}. At least one check lacks independent repository evidence.`
          : 'Insufficient AI evidence. Confirm the scope before scoring.',
      };
    }

    // Special nuanced handling for A5, A15, C1, C3
    if (spec.id === 'A5') {
      const failed = relevantFindings.filter((f) => !f.passed);
      if (failed.length > 0) {
        return {
          id: spec.id,
          block: spec.block,
          blockTitle: spec.blockTitle,
          control: spec.control,
          reference: spec.reference,
          score: 0,
          maxScore: 2,
          provenance: 'GAP_IN_CODE',
          mappedRules: spec.mappedRules,
          notes: `Failed ${failed.map((f) => f.ruleId).join(', ')}: ${failed[0]?.summary ?? 'Guardrail gap detected.'}`,
        };
      }
      if (hasAdversarialTesting) {
        return {
          id: spec.id,
          block: spec.block,
          blockTitle: spec.blockTitle,
          control: spec.control,
          reference: spec.reference,
          score: 2,
          maxScore: 2,
          provenance: 'VERIFIED_IN_CODE',
          mappedRules: spec.mappedRules,
          notes: `Verified at commit ${shortCommit} (${scanDate}): tool/output boundaries pass + external adversarial/SARIF report ingested.`,
        };
      }
      return {
        id: spec.id,
        block: spec.block,
        blockTitle: spec.blockTitle,
        control: spec.control,
        reference: spec.reference,
        score: 1,
        maxScore: 2,
        provenance: 'VERIFIED_IN_CODE',
        mappedRules: spec.mappedRules,
        notes: `Partly verified at commit ${shortCommit}: static tool/output guardrails pass (${spec.mappedRules.join(', ')}); pass --with-promptfoo or --with-sarif for 2/2.`,
      };
    }

    if (spec.id === 'A15' || spec.id === 'C3') {
      const blockers = crxo.findings.filter((f) => !f.passed && f.severity === 'blocker');
      if (blockers.length > 0) {
        return {
          id: spec.id,
          block: spec.block,
          blockTitle: spec.blockTitle,
          control: spec.control,
          reference: spec.reference,
          score: 0,
          maxScore: 2,
          provenance: 'GAP_IN_CODE',
          mappedRules: spec.mappedRules,
          notes: `${blockers.length} open blocker(s) at commit ${shortCommit} (${blockers.map((b) => b.ruleId).join(', ')}).`,
        };
      }
      if (hasAdversarialTesting) {
        return {
          id: spec.id,
          block: spec.block,
          blockTitle: spec.blockTitle,
          control: spec.control,
          reference: spec.reference,
          score: 2,
          maxScore: 2,
          provenance: 'VERIFIED_IN_CODE',
          mappedRules: spec.mappedRules,
          notes: `Dated deterministic audit + adversarial/SARIF evidence recorded at commit ${shortCommit} on ${scanDate}.`,
        };
      }
      return {
        id: spec.id,
        block: spec.block,
        blockTitle: spec.blockTitle,
        control: spec.control,
        reference: spec.reference,
        score: 1,
        maxScore: 2,
        provenance: 'VERIFIED_IN_CODE',
        mappedRules: spec.mappedRules,
        notes: `Deterministic CRXO scan passed 0 blockers at commit ${shortCommit} (${scanDate}); attach --with-promptfoo or --with-sarif for 2/2 attacker test proof.`,
      };
    }

    if (spec.id === 'C1') {
      return {
        id: spec.id,
        block: spec.block,
        blockTitle: spec.blockTitle,
        control: spec.control,
        reference: spec.reference,
        score: 1,
        maxScore: 2,
        provenance: 'VERIFIED_IN_CODE',
        mappedRules: spec.mappedRules,
        notes: `CycloneDX 1.7 AI-BOM generated at commit ${shortCommit}; add governance2027.C1 in crxo.config.json to declare consumer/employee decision scope for 2/2.`,
      };
    }

    if (relevantFindings.length === 0) {
      return {
        id: spec.id,
        block: spec.block,
        blockTitle: spec.blockTitle,
        control: spec.control,
        reference: spec.reference,
        score: null,
        maxScore: 2,
        provenance: 'NEEDS_FOUNDER_INPUT',
        mappedRules: spec.mappedRules,
        notes: 'Mapped rule was not present in manifest; re-run with @crxo/cli >= 0.3.0.',
      };
    }

    const failedBlockers = relevantFindings.filter((f) => !f.passed && f.severity === 'blocker');
    const failedWarnings = relevantFindings.filter((f) => !f.passed && f.severity !== 'blocker');

    if (failedBlockers.length > 0) {
      return {
        id: spec.id,
        block: spec.block,
        blockTitle: spec.blockTitle,
        control: spec.control,
        reference: spec.reference,
        score: 0,
        maxScore: 2,
        provenance: 'GAP_IN_CODE',
        mappedRules: spec.mappedRules,
        notes: `Blocker in ${failedBlockers.map((f) => f.ruleId).join(', ')}: ${failedBlockers[0]?.summary ?? ''}`,
      };
    }

    if (failedWarnings.length > 0) {
      const scoreVal: 0 | 1 = relevantFindings.length === 1 ? 0 : 1;
      return {
        id: spec.id,
        block: spec.block,
        blockTitle: spec.blockTitle,
        control: spec.control,
        reference: spec.reference,
        score: scoreVal,
        maxScore: 2,
        provenance: 'GAP_IN_CODE',
        mappedRules: spec.mappedRules,
        notes: `Warning in ${failedWarnings.map((f) => f.ruleId).join(', ')}: ${failedWarnings[0]?.summary ?? ''}`,
      };
    }

    const evidenceSample = Array.from(
      new Set(relevantFindings.flatMap((f) => f.evidenceFiles)),
    ).slice(0, 3);
    const citationSuffix = evidenceSample.length > 0 ? ` [${evidenceSample.join(', ')}]` : '';

    return {
      id: spec.id,
      block: spec.block,
      blockTitle: spec.blockTitle,
      control: spec.control,
      reference: spec.reference,
      score: 2,
      maxScore: 2,
      provenance: 'VERIFIED_IN_CODE',
      mappedRules: spec.mappedRules,
      notes: `Verified in code at commit ${shortCommit} (${scanDate}) via ${relevantFindings.map((f) => f.ruleId).join(', ')}${citationSuffix}.`,
    };
  });

  function summarizeBlock(block: Scorecard2027BlockId, blockTitle: string): Scorecard2027BlockSummary {
    const subset = rows.filter((r) => r.block === block);
    const maxPoints = subset.length * 2;
    const earnedPoints = subset.reduce<number>((sum, r) => sum + (r.score ?? 0), 0);
    const unscoredCount = subset.filter((r) => r.score === null).length;
    const verifiedInCodeCount = subset.filter((r) => r.provenance === 'VERIFIED_IN_CODE').length;
    const declaredPolicyCount = subset.filter((r) => r.provenance === 'DECLARED_POLICY').length;
    const gapsCount = subset.filter((r) => r.provenance === 'GAP_IN_CODE').length;
    return {
      block,
      blockTitle,
      earnedPoints,
      maxPoints,
      scorePercent: maxPoints > 0 ? Math.round((earnedPoints / maxPoints) * 100) : 0,
      unscoredCount,
      verifiedInCodeCount,
      declaredPolicyCount,
      gapsCount,
    };
  }

  const blockA = summarizeBlock('A', BLOCK_A_TITLE);
  const blockB = summarizeBlock('B', BLOCK_B_TITLE);
  const blockC = summarizeBlock('C', BLOCK_C_TITLE);

  const earnedPoints = blockA.earnedPoints + blockB.earnedPoints + blockC.earnedPoints;
  const unscoredCount = blockA.unscoredCount + blockB.unscoredCount + blockC.unscoredCount;
  const zerosToFixCount = rows.filter((r) => r.score === 0).length;
  const verifiedInCodeCount =
    blockA.verifiedInCodeCount + blockB.verifiedInCodeCount + blockC.verifiedInCodeCount;
  const declaredPolicyCount =
    blockA.declaredPolicyCount + blockB.declaredPolicyCount + blockC.declaredPolicyCount;

  return {
    framework: 'AI Security Scorecard 2027',
    organizationName: crxo.organizationName,
    commitSha: crxo.commitSha,
    scannedAt: crxo.scannedAt,
    rows,
    blocks: {
      A: blockA,
      B: blockB,
      C: blockC,
    },
    totals: {
      earnedPoints,
      maxPoints: 66,
      scorePercent: Math.round((earnedPoints / 66) * 100),
      unscoredCount,
      zerosToFixCount,
      verifiedInCodeCount,
      declaredPolicyCount,
    },
  };
}
