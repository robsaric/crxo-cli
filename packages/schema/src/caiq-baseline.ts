export type CaiqEvidenceMode =
  | 'CODE_VERIFIABLE'
  | 'HYBRID_CODE_AND_POLICY'
  | 'POLICY_ONLY';

export interface CaiqSeedQuestion {
  questionId: string;
  aicmControlId: string;
  domain: string;
  owaspAgenticRef?: string;
  buyerPriority: 'critical' | 'high' | 'standard';
  question: string;
  mappedCrxoRules: string[];
  evidenceMode: CaiqEvidenceMode;
  passTemplate: string;
  missingEvidenceFallback: string;
}

export interface CaiqBaselineAnswer {
  questionId: string;
  domain: string;
  question: string;
  answer: string;
  /**
   * NEEDS_OWNER_INPUT is written from CLI 0.4.3. Reports from earlier versions
   * file those rows as NEEDS_REMEDIATION and stay valid.
   */
  status: 'VERIFIED_IN_CODE' | 'DECLARED_POLICY' | 'NEEDS_REMEDIATION' | 'NEEDS_OWNER_INPUT';
  citations: string[];
}

export interface CaiqEvaluationFindingInput {
  ruleId: string;
  passed: boolean;
  severity: 'blocker' | 'warning' | 'pass' | 'info';
  evidenceFiles: string[];
  summary: string;
}

export interface CaiqEvaluationSubprocessorInput {
  name: string;
  category: string;
  declaredRegion: string;
  zeroDataRetentionVerified: boolean;
  trainingOptOutVerified: boolean;
}

export interface CaiqEvaluationMcpInput {
  serverName: string;
  transport: string;
  versionPinned: boolean;
  autoApproveEnabled: boolean;
}

/**
 * Top 25 Enterprise AI Buyer Seed Questions aligned to CSA AICM v1.1 / AI-CAIQ v1.1
 * (247 control objectives across 18 domains, 320 AI-CAIQ questions) with OWASP Agentic Top 10 cross-maps.
 */
export const CSA_AI_CAIQ_V1_1_BASELINE: CaiqSeedQuestion[] = [
  {
    questionId: 'CAIQ-AI-01',
    aicmControlId: 'AIS-01',
    domain: 'Application & Interface Security',
    buyerPriority: 'critical',
    question:
      'Do you maintain an accurate, up-to-date inventory (AI-BOM) of all foundation models, AI SDKs, and third-party AI APIs integrated into the production application?',
    mappedCrxoRules: ['CRXO-001', 'CRXO-018'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified in repository lockfiles and SDK manifests at commit {{commitSha}}: {{subprocessorList}}.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] No deterministic lockfile or AI SDK inventory detected.',
  },
  {
    questionId: 'CAIQ-AI-02',
    aicmControlId: 'DSP-05',
    domain: 'Data Security & Privacy',
    buyerPriority: 'critical',
    question:
      'Is customer data (prompts, completions, uploaded files, or metadata) ever used to train, fine-tune, or improve foundation models operated by you or your LLM subprocessors?',
    mappedCrxoRules: ['CRXO-003', 'CRXO-004'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Verified commercial API-only integration at commit {{commitSha}} with training opt-out declared in crxo.config.json; confirm executed subprocessor DPA on file.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Confirm commercial API tier with contractual training opt-out across all detected LLM SDKs.',
  },
  {
    questionId: 'CAIQ-AI-03',
    aicmControlId: 'DSP-04',
    domain: 'Data Security & Privacy',
    buyerPriority: 'critical',
    question:
      'Are Zero-Data-Retention (ZDR) or bounded prompt-retention settings technically enforced on outbound LLM API requests?',
    mappedCrxoRules: ['CRXO-003'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Verified at commit {{commitSha}}: API client configuration enforces store:false / ZDR flags per CRXO-003.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Explicit store:false or provider ZDR approval not verified in code; document provider retention window (e.g., 30-day abuse monitoring).',
  },
  {
    questionId: 'CAIQ-AI-04',
    aicmControlId: 'DSP-01',
    domain: 'Data Security & Privacy',
    buyerPriority: 'critical',
    question:
      'Does your AI pipeline ingest, store, or transmit regulated data (PHI under PHIPA/HIPAA, PCI cardholder data, or government IDs) to external LLM endpoints?',
    mappedCrxoRules: ['CRXO-012', 'CRXO-015'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'No raw prompt logging detected (CRXO-012) and tenant isolation enforced (CRXO-015); confirm zero-PHI or BAA data classification boundary in custom_policies_md.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Declare exact data classification scope (Zero-PHI vs. BAA-covered PHI) and PII stripping controls.',
  },
  {
    questionId: 'CAIQ-AI-05',
    aicmControlId: 'STA-03',
    domain: 'Supply Chain Management, Transparency & Accountability',
    buyerPriority: 'critical',
    question:
      'Have all downstream AI subprocessors, including vector databases and LLM observability/tracing tools (e.g., LangSmith, Langfuse, Helicone), been disclosed to customers?',
    mappedCrxoRules: ['CRXO-001', 'CRXO-013', 'CRXO-014'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: all detected LLM, vector store, and observability SDKs are enumerated in the public ai-trust.json subprocessor matrix.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Undisclosed tracing or vector SDK detected in dependencies; add to DPA subprocessor list.',
  },
  {
    questionId: 'CAIQ-AI-06',
    aicmControlId: 'MDS-03',
    domain: 'Model Security',
    buyerPriority: 'high',
    question:
      'Are production model identifiers pinned to immutable dated versions rather than unversioned floating aliases (e.g., -latest) to prevent silent behavioral drift?',
    mappedCrxoRules: ['CRXO-002'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: model identifiers use pinned version strings (Rule CRXO-002 PASS).',
    missingEvidenceFallback:
      '[Needs Remediation] Unpinned or floating model alias detected; pin explicit dated model snapshots before enterprise deployment.',
  },
  {
    questionId: 'CAIQ-AI-07',
    aicmControlId: 'MDS-06',
    domain: 'Model Security',
    owaspAgenticRef: 'ASI01 / ASI02',
    buyerPriority: 'critical',
    question:
      'What technical guardrails prevent prompt injection, unauthorized tool execution, or unintended write actions by autonomous AI agents?',
    mappedCrxoRules: ['CRXO-006', 'CRXO-008'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Verified at commit {{commitSha}}: no wildcard tool permissions or auto-approve execution hooks present in agent configs (CRXO-008 PASS).',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Document server-side schema validation, human-in-the-loop approval gates, and read-only API scopes.',
  },
  {
    questionId: 'CAIQ-AI-08',
    aicmControlId: 'MDS-08',
    domain: 'Model Security',
    owaspAgenticRef: 'ASI04',
    buyerPriority: 'critical',
    question:
      'If Model Context Protocol (MCP) servers or external agent tools are used, are all servers inventoried, transport-restricted, and pinned to exact package versions?',
    mappedCrxoRules: ['CRXO-006', 'CRXO-007'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: MCP inventory exported (CRXO-006) with zero unpinned npx -y or uvx tool references (CRXO-007 PASS).',
    missingEvidenceFallback:
      '[Needs Remediation] Unpinned MCP server command detected; pin exact semantic versions or disable unused MCP entries.',
  },
  {
    questionId: 'CAIQ-AI-09',
    aicmControlId: 'IAM-04',
    domain: 'Identity & Access Management',
    owaspAgenticRef: 'ASI03',
    buyerPriority: 'critical',
    question:
      'Are API keys, bearer tokens, and service credentials strictly excluded from committed source files, MCP JSON configs, and coding-agent context windows?',
    mappedCrxoRules: ['CRXO-009', 'CRXO-010', 'CRXO-011'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: zero hardcoded tokens in agent/MCP configs (CRXO-009), .env ignored in git (CRXO-011), and agent-ignore file present (CRXO-010).',
    missingEvidenceFallback:
      '[Needs Remediation] Missing .agentignore/.gitignore protection or hardcoded secret pattern detected.',
  },
  {
    questionId: 'CAIQ-AI-10',
    aicmControlId: 'IAM-01',
    domain: 'Identity & Access Management',
    buyerPriority: 'critical',
    question:
      'How is strict multi-tenant data isolation enforced across application databases, embeddings/vector stores, and AI context retrieval?',
    mappedCrxoRules: ['CRXO-013', 'CRXO-015'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Verified at commit {{commitSha}}: PostgreSQL Row Level Security (RLS) enabled across tenant tables (CRXO-015 PASS).',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Document tenant-scoped org_id filtering across database queries and RAG namespaces.',
  },
  {
    questionId: 'CAIQ-AI-11',
    aicmControlId: 'DSP-09',
    domain: 'Data Security & Privacy',
    buyerPriority: 'high',
    question:
      'Where are customer databases and AI inference endpoints geographically hosted (data residency), and can regional pinning be enforced?',
    mappedCrxoRules: ['CRXO-005'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Verified declared cloud/AI hosting regions in configuration at commit {{commitSha}} (CRXO-005 PASS).',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Explicit region environment pins not detected; state exact cloud and LLM processing regions.',
  },
  {
    questionId: 'CAIQ-AI-12',
    aicmControlId: 'LOG-02',
    domain: 'Logging & Monitoring',
    buyerPriority: 'high',
    question:
      'Do application logs redact or exclude raw customer prompts, LLM completions, and sensitive payload fields?',
    mappedCrxoRules: ['CRXO-012'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: static scan found zero unredacted console/logger dumps of raw prompt or completion objects (CRXO-012 PASS).',
    missingEvidenceFallback:
      '[Needs Remediation] Raw prompt or completion logging call detected; remove or apply field-level redaction.',
  },
  {
    questionId: 'CAIQ-AI-13',
    aicmControlId: 'DSP-06',
    domain: 'Data Security & Privacy',
    buyerPriority: 'high',
    question:
      'Upon contract termination or deletion request, how are customer records, cached AI outputs, and embeddings permanently purged, and within what SLA?',
    mappedCrxoRules: ['CRXO-020'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Verified cascading tenant deletion constraints in schema migrations at commit {{commitSha}} (CRXO-020 PASS); confirm contractual purge SLA days.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] State exact customer data deletion SLA (e.g., 30 days) and backup purge schedule.',
  },
  {
    questionId: 'CAIQ-AI-14',
    aicmControlId: 'AIS-08',
    domain: 'Application & Interface Security',
    owaspAgenticRef: 'ASI08',
    buyerPriority: 'high',
    question:
      'Are AI inference endpoints protected by rate limits, token/output caps, and cost circuit breakers to prevent denial-of-wallet and cascading agent loops?',
    mappedCrxoRules: ['CRXO-017'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: AI route handlers enforce request rate limiting and bounded token limits (CRXO-017 PASS).',
    missingEvidenceFallback:
      '[Needs Remediation] No explicit rate limiter or maxTokens cap detected on AI API endpoints.',
  },
  {
    questionId: 'CAIQ-AI-15',
    aicmControlId: 'I&S-02',
    domain: 'Infrastructure Security (AICM v1.1 I&S, legacy IVS)',
    buyerPriority: 'high',
    question:
      'Are all inbound webhooks (billing, CI/CD, third-party integrations) protected by cryptographic HMAC signature verification before payload processing?',
    mappedCrxoRules: ['CRXO-016'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: inbound webhook handlers enforce cryptographic signature verification (CRXO-016 PASS).',
    missingEvidenceFallback:
      '[Needs Remediation] Webhook route lacks verified HMAC signature check.',
  },
  {
    questionId: 'CAIQ-AI-16',
    aicmControlId: 'CCC-02',
    domain: 'Change Control & Configuration Management',
    buyerPriority: 'high',
    question:
      'Are third-party software dependencies pinned via deterministic lockfiles and verified through automated CI checks prior to production deployment?',
    mappedCrxoRules: ['CRXO-018'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: deterministic lockfile committed with zero insecure git URLs (CRXO-018 PASS).',
    missingEvidenceFallback:
      '[Needs Remediation] Commit a deterministic lockfile (pnpm-lock.yaml, package-lock.json, or uv.lock) and enforce frozen installs in CI.',
  },
  {
    questionId: 'CAIQ-AI-17',
    aicmControlId: 'GRC-04',
    domain: 'Governance, Risk & Compliance',
    buyerPriority: 'standard',
    question:
      'Do you publish a dedicated security contact, vulnerability disclosure channel (security.txt), and machine-readable AI security posture manifest?',
    mappedCrxoRules: ['CRXO-019'],
    evidenceMode: 'CODE_VERIFIABLE',
    passTemplate:
      'Verified at commit {{commitSha}}: public /.well-known/security.txt and CycloneDX 1.7 ai-trust.json endpoints present (CRXO-019 PASS).',
    missingEvidenceFallback:
      '[Needs Remediation] Publish /.well-known/security.txt and link your CRXO AI Trust Passport.',
  },
  {
    questionId: 'CAIQ-AI-18',
    aicmControlId: 'MDS-05',
    domain: 'Model Security',
    owaspAgenticRef: 'ASI06',
    buyerPriority: 'high',
    question:
      'How do you validate and sanitize external documents, CSVs, or user-supplied context before passing them into LLM prompts or RAG pipelines?',
    mappedCrxoRules: ['CRXO-013', 'CRXO-017'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Structured schema validation detected; confirm input size limits, file-type allowlists, and indirect prompt-injection handling in policy.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Document input validation, MIME allowlisting, and untrusted-context separation.',
  },
  {
    questionId: 'CAIQ-AI-19',
    aicmControlId: 'CEK-03',
    domain: 'Cryptography, Encryption & Key Management',
    buyerPriority: 'critical',
    question:
      'Is all customer data encrypted in transit (TLS 1.2/1.3) and at rest (AES-256), and how are encryption keys managed and rotated?',
    mappedCrxoRules: ['CRXO-005', 'CRXO-015'],
    evidenceMode: 'POLICY_ONLY',
    passTemplate:
      'Inherited TLS 1.2+/AES-256 controls from declared infrastructure providers; confirm key management policy in custom_policies_md.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Confirm TLS 1.2+/1.3 in transit, AES-256 at rest, and KMS key rotation schedule.',
  },
  {
    questionId: 'CAIQ-AI-20',
    aicmControlId: 'IAM-09',
    domain: 'Identity & Access Management',
    buyerPriority: 'high',
    question:
      'Do you support Single Sign-On (SAML 2.0 / OIDC), enforced MFA for internal administrative access, and least-privilege Role-Based Access Control (RBAC)?',
    mappedCrxoRules: ['CRXO-015'],
    evidenceMode: 'POLICY_ONLY',
    passTemplate:
      'Confirm internal admin MFA enforcement and customer SSO/RBAC availability in custom_policies_md.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] State customer SSO availability, RBAC tiers, and mandatory MFA for production access.',
  },
  {
    questionId: 'CAIQ-AI-21',
    aicmControlId: 'A&A-01',
    domain: 'Audit & Assurance',
    buyerPriority: 'critical',
    question:
      'What independent third-party security certifications or audits (SOC 2 Type I/II, ISO 27001, ISO 42001) and annual penetration tests have you completed?',
    mappedCrxoRules: [],
    evidenceMode: 'POLICY_ONLY',
    passTemplate:
      'Declared assurance posture documented in custom_policies_md (CRXO attests repository config, not a CPA SOC 2 opinion).',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] State exact SOC 2 / ISO status (or target window) and date of last third-party penetration test.',
  },
  {
    questionId: 'CAIQ-AI-22',
    aicmControlId: 'SEF-02',
    domain: 'Security Incident Management',
    buyerPriority: 'critical',
    question:
      'What is your formal security incident response plan and contractual customer breach notification SLA (e.g., within 24, 48, or 72 hours)?',
    mappedCrxoRules: ['CRXO-019'],
    evidenceMode: 'POLICY_ONLY',
    passTemplate:
      'Declared incident response process and breach notification SLA documented in custom_policies_md.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Specify contractual customer breach notification window (e.g., 72 hours) and incident lead.',
  },
  {
    questionId: 'CAIQ-AI-23',
    aicmControlId: 'TVM-02',
    domain: 'Threat & Vulnerability Management',
    buyerPriority: 'high',
    question:
      'How do you continuously scan codebases, dependencies, and agent configurations for vulnerabilities, and what are your Critical/High remediation SLAs?',
    mappedCrxoRules: ['CRXO-007', 'CRXO-018'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Automated CRXO CI checks enabled at commit {{commitSha}}; confirm Critical/High CVE remediation SLAs (e.g., 7/30 days) in policy.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Specify dependency scanning cadence and Critical/High vulnerability remediation SLAs.',
  },
  {
    questionId: 'CAIQ-AI-24',
    aicmControlId: 'GRC-02',
    domain: 'Governance, Risk & Compliance',
    buyerPriority: 'high',
    question:
      'How does your product address AI regulatory obligations (EU AI Act transparency/risk classification, PIPEDA/PHIPA, GDPR Art. 28 DPA, or HIPAA BAA where applicable)?',
    mappedCrxoRules: ['CRXO-001', 'CRXO-005'],
    evidenceMode: 'POLICY_ONLY',
    passTemplate:
      'Declared regulatory scope and DPA/BAA availability documented in custom_policies_md.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] State applicable regulatory posture (GDPR DPA, PIPEDA/PHIPA, HIPAA BAA, EU AI Act tier).',
  },
  {
    questionId: 'CAIQ-AI-25',
    aicmControlId: 'MDS-10',
    domain: 'Model Security',
    buyerPriority: 'standard',
    question:
      'Do you maintain human-in-the-loop oversight, output explainability/citations, and fallback controls when AI outputs are low confidence or unavailable?',
    mappedCrxoRules: ['CRXO-002', 'CRXO-008'],
    evidenceMode: 'HYBRID_CODE_AND_POLICY',
    passTemplate:
      'Deterministic workflow guardrails verified (CRXO-008); confirm human approval boundaries and graceful degradation behavior in policy.',
    missingEvidenceFallback:
      '[Requires Founder/CISO Confirmation] Describe human review requirements and non-AI fallback paths.',
  },
];

// Backward-compatible alias
export const CSA_AI_CAIQ_V1_1_SEED_QUESTIONS = CSA_AI_CAIQ_V1_1_BASELINE;

export function buildCaiqBaselineAnswers(params: {
  findings: CaiqEvaluationFindingInput[];
  subprocessors: CaiqEvaluationSubprocessorInput[];
  mcpServers: CaiqEvaluationMcpInput[];
  commitSha: string;
  /** Kept for source compatibility. A config file alone never establishes a policy. */
  hasDeclaredPolicies?: boolean;
  policies?: { trainingOptOut?: boolean; zeroDataRetention?: boolean };
}): CaiqBaselineAnswer[] {
  const findingsByRule = new Map(params.findings.map((f) => [f.ruleId, f]));
  const shortSha = params.commitSha.startsWith('REPLACE_WITH_')
    ? params.commitSha
    : params.commitSha.slice(0, 7);
  return CSA_AI_CAIQ_V1_1_BASELINE.map((q) => {
    const mappedFindings = q.mappedCrxoRules
      .map((ruleId) => findingsByRule.get(ruleId))
      .filter((f): f is CaiqEvaluationFindingInput => Boolean(f));

    const allPassed =
      mappedFindings.length > 0 && mappedFindings.length === q.mappedCrxoRules.length && mappedFindings.every((finding) => finding.passed);

    const citations = new Set<string>();
    for (const f of mappedFindings) {
      const filesPart =
        f.evidenceFiles.length > 0
          ? ` (${f.evidenceFiles.slice(0, 2).join(', ')})`
          : '';
      const rawCitation = `${f.ruleId} [${f.passed ? 'PASS' : f.severity.toUpperCase()}]${filesPart}`;
      const bounded =
        rawCitation.length > 240 ? `${rawCitation.slice(0, 237)}...` : rawCitation;
      citations.add(bounded);
    }
    if (citations.size === 0) {
      citations.add(params.commitSha === 'unknown' ? 'Working-copy scan' : `Commit ${shortSha}`);
    }

    const row = { questionId: q.questionId, domain: q.domain, question: q.question };
    const policyKey = q.questionId === 'CAIQ-AI-02' ? 'trainingOptOut'
      : q.questionId === 'CAIQ-AI-03' ? 'zeroDataRetention' : undefined;
    const declaration = policyKey && params.policies?.[policyKey];
    if (allPassed && typeof declaration === 'boolean') {
      citations.add('crxo.config.json');
      return {
        ...row, citations: Array.from(citations), status: 'DECLARED_POLICY',
        answer: `Configuration states ${policyKey}=${declaration}. Confirm the current policy, provider terms and account settings before reuse.`,
      };
    }

    // Limit answers to actual observations. A template cannot prove contractual
    // obligations or production behavior, even when every detector returned clean.
    const observed = allPassed && q.evidenceMode === 'CODE_VERIFIABLE' &&
      mappedFindings.every(f => f.evidenceFiles.length > 0 &&
        !f.evidenceFiles.some(file => file.startsWith('crxo.config.json')));
    if (observed) {
      return {
        ...row, citations: Array.from(citations), status: 'VERIFIED_IN_CODE',
        answer: 'Repository observations only. Confirm applicability to production. ' +
          mappedFindings.map(f => f.summary).join(' ').slice(0, 1100),
      };
    }

    // A row needs remediation only when one of its mapped checks failed.
    // Otherwise the evidence does not settle it and the owner answers it.
    const gaps = mappedFindings.filter(f => !f.passed).map(f => f.ruleId);
    if (gaps.length > 0) {
      return {
        ...row, citations: Array.from(citations), status: 'NEEDS_REMEDIATION',
        answer: `Review ${gaps.join(', ')} and confirm the answer with the owner.`,
      };
    }
    return {
      ...row, citations: Array.from(citations), status: 'NEEDS_OWNER_INPUT',
      answer: 'Needs owner input. The available evidence does not establish this answer.',
    };
  });
}
