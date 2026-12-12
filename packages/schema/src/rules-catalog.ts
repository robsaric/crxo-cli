export const CRXO_RULE_IDS = [
  'CRXO-001',
  'CRXO-002',
  'CRXO-003',
  'CRXO-004',
  'CRXO-005',
  'CRXO-006',
  'CRXO-007',
  'CRXO-008',
  'CRXO-009',
  'CRXO-010',
  'CRXO-011',
  'CRXO-012',
  'CRXO-013',
  'CRXO-014',
  'CRXO-015',
  'CRXO-016',
  'CRXO-017',
  'CRXO-018',
  'CRXO-019',
  'CRXO-020',
  'CRXO-021',
  'CRXO-022',
  'CRXO-023',
  'CRXO-024',
  'CRXO-025',
  'CRXO-026',
] as const;

export type CrxoRuleId = (typeof CRXO_RULE_IDS)[number];

export interface CrxoRuleDefinition {
  ruleId: CrxoRuleId;
  title: string;
  caiqControlId: string;
  domain: string;
  owaspAgenticRef?: string;
  defaultFailSeverity: 'blocker' | 'warning' | 'info';
  targetFiles: string;
  description: string;
  remediation: string;
}

export const CRXO_RULES_CATALOG: readonly CrxoRuleDefinition[] = [
  {
    ruleId: 'CRXO-001',
    title: 'AI SDK & Agent Framework Inventory',
    caiqControlId: 'AIS-01',
    domain: 'Application & Interface Security',
    defaultFailSeverity: 'info',
    targetFiles: 'package.json, pyproject.toml, requirements.txt',
    description:
      'Enumerates all LLM and agent SDKs (openai, @anthropic-ai/sdk, @google/genai, ai, langchain, llamaindex, bedrock) for CycloneDX 1.7 AI-BOM generation.',
    remediation:
      'Keep AI SDK dependencies declared in standard package manifests so automated AI-BOM generation stays synchronized.',
  },
  {
    ruleId: 'CRXO-002',
    title: 'Immutable Model Version Pinning',
    caiqControlId: 'MDS-03',
    domain: 'Model Security',
    defaultFailSeverity: 'warning',
    targetFiles: '*.ts, *.tsx, *.py, .env.example',
    description:
      'Checks referenced model identifiers for immutable dated/versioned IDs instead of mutable -latest aliases.',
    remediation:
      'Pin the fixed model ID the provider publishes (for example gpt-4o-2024-11-20 or claude-haiku-4-5-20251001) instead of a -latest tag or an alias.',
  },
  {
    ruleId: 'CRXO-003',
    title: 'Zero-Data-Retention (ZDR) & Store Flag Configuration',
    caiqControlId: 'DSP-04',
    domain: 'Data Security & Privacy',
    defaultFailSeverity: 'warning',
    targetFiles: '*.ts, *.py, crxo.config.json',
    description:
      'Checks for non-storage flags near recognized OpenAI calls. Provider retention requires separate evidence.',
    remediation:
      'Pass store: false on OpenAI completions/responses calls and document enterprise ZDR terms in crxo.config.json.',
  },
  {
    ruleId: 'CRXO-004',
    title: 'Commercial API & Training Opt-Out Enforcement',
    caiqControlId: 'DSP-05',
    domain: 'Data Security & Privacy',
    defaultFailSeverity: 'blocker',
    targetFiles: '*.ts, *.py, crxo.config.json',
    description:
      'Flags known proxy URL patterns, prompt dump patterns and an explicit negative training opt-out declaration. Confirm provider terms separately.',
    remediation:
      'Remove third-party consumer proxy base URLs and local prompt dump writes; route inference through commercial zero-training API endpoints.',
  },
  {
    ruleId: 'CRXO-005',
    title: 'Explicit Cloud & AI Data Residency Pinning',
    caiqControlId: 'DSP-09',
    domain: 'Data Security & Privacy',
    defaultFailSeverity: 'warning',
    targetFiles: '.env.example, supabase/config.toml, crxo.config.json, IaC files',
    description:
      'Verifies explicit cloud and AI region pinning (AWS_REGION, VERTEX_LOCATION, or crxo.config.json dataResidency) instead of wildcard routing.',
    remediation:
      'Declare explicit cloud and inference regions in .env.example, IaC templates, or crxo.config.json.',
  },
  {
    ruleId: 'CRXO-006',
    title: 'MCP Server & Transport Inventory',
    caiqControlId: 'MCP-01',
    domain: 'Application & Interface Security',
    owaspAgenticRef: 'ASI04 Agentic Supply Chain Vulnerabilities',
    defaultFailSeverity: 'info',
    targetFiles: '.mcp.json, .cursor/mcp.json, .claude/settings.json',
    description:
      'Inventories every configured Model Context Protocol (MCP) server and transport (stdio, sse, streamable-http).',
    remediation:
      'Maintain an explicit, reviewed list of approved MCP servers and remove unused tool integrations.',
  },
  {
    ruleId: 'CRXO-007',
    title: 'MCP Supply Chain Version Pinning (CVE-2026-47751)',
    caiqControlId: 'MCP-02',
    domain: 'Supply Chain & Model Security',
    owaspAgenticRef: 'ASI04 Agentic Supply Chain Vulnerabilities',
    defaultFailSeverity: 'blocker',
    targetFiles: '.mcp.json, .cursor/mcp.json, .claude/settings.json',
    description:
      'Blocks unpinned npx -y <pkg> or uvx <pkg> MCP server commands lacking an exact @x.y.z or ==x.y.z version pin.',
    remediation:
      'Pin every npx or uvx MCP server invocation to an exact immutable version (for example @modelcontextprotocol/server-postgres@0.6.2).',
  },
  {
    ruleId: 'CRXO-008',
    title: 'MCP Least-Privilege Execution Guardrails (CVE-2025-59536)',
    caiqControlId: 'MCP-03',
    domain: 'Model Security & IAM',
    owaspAgenticRef: 'ASI05 Unexpected Code Execution (RCE)',
    defaultFailSeverity: 'blocker',
    targetFiles: '.claude/settings.json, .mcp.json, .agents/',
    description:
      'Blocks wildcard allowedTools: ["*"], autoApprove flags, or unreviewed pre-trust shell execution hooks in agent configs.',
    remediation:
      'Replace wildcard tool permissions with explicit per-tool allowlists, disable autoApprove, and remove automatic pre-trust shell hooks.',
  },
  {
    ruleId: 'CRXO-009',
    title: 'MCP & Agent Config Secret Hygiene (CVE-2026-21852)',
    caiqControlId: 'IAM-04',
    domain: 'Identity & Access Management',
    owaspAgenticRef: 'ASI03 Identity and Privilege Abuse',
    defaultFailSeverity: 'blocker',
    targetFiles: 'All MCP & agent JSON/YAML files',
    description:
      'Blocks literal API keys (sk-, Bearer tokens, ghp_, xoxb-, or hardcoded credentials) committed inside MCP or agent configs.',
    remediation:
      'Remove hardcoded secrets from committed agent configs, rotate exposed tokens immediately, and inject credentials via environment variable references.',
  },
  {
    ruleId: 'CRXO-010',
    title: 'Coding-Agent Context Isolation (.agentignore)',
    caiqControlId: 'DSP-07',
    domain: 'Data Security & Privacy',
    owaspAgenticRef: 'LLM02:2026 Sensitive Information Disclosure',
    defaultFailSeverity: 'warning',
    targetFiles: '.agentignore, .claudeignore, .cursorignore',
    description:
      'Checks that the repository includes an agent-ignore file blocking .env*, *.pem, *.key, and database dumps from coding-agent context.',
    remediation:
      'Commit a .agentignore file blocking .env*, *.pem, *.key, .crxo/credentials.json, and SQL dumps.',
  },
  {
    ruleId: 'CRXO-011',
    title: 'Environment Secret Isolation (.gitignore & .env.example)',
    caiqControlId: 'IAM-05',
    domain: 'Identity & Access Management',
    defaultFailSeverity: 'blocker',
    targetFiles: '.gitignore, .env.example',
    description:
      'Blocks repositories whose .gitignore omits .env* rules and maps .env.example variable names to known subprocessors.',
    remediation:
      'Add .env and .env.* (with !.env.example) to .gitignore and keep .env.example free of live credentials.',
  },
  {
    ruleId: 'CRXO-012',
    title: 'Prompt & Completion Logging Redaction',
    caiqControlId: 'LOG-02',
    domain: 'Logging & Monitoring',
    defaultFailSeverity: 'warning',
    targetFiles: '*.ts, *.tsx, *.py',
    description:
      'Flags console.log or structured logger calls that print raw messages, prompt, or completion objects without redaction.',
    remediation:
      'Log only token counts, latency, and correlation IDs; scrub or redact prompt and completion bodies before logging.',
  },
  {
    ruleId: 'CRXO-013',
    title: 'Vector Store & RAG Subprocessor Disclosure',
    caiqControlId: 'DSP-11',
    domain: 'Data Security & Privacy',
    defaultFailSeverity: 'info',
    targetFiles: 'Lockfiles, package.json, pyproject.toml, supabase/migrations/*.sql',
    description:
      'Detects Pinecone, Weaviate, Qdrant, Upstash Vector, Chroma, or pgvector so RAG storage appears in the subprocessor manifest.',
    remediation:
      'Document every detected vector database and embedding store in your AI subprocessor list and DPA addendum.',
  },
  {
    ruleId: 'CRXO-014',
    title: 'Shadow LLM Tracing & Observability Detection',
    caiqControlId: 'STA-03',
    domain: 'Supply Chain & Transparency',
    defaultFailSeverity: 'warning',
    targetFiles: 'package.json, pyproject.toml, .env.example',
    description:
      'Flags LLM observability SDKs (langsmith, langfuse, helicone, braintrust, arize, portkey) that capture prompts and are frequently omitted from DPAs.',
    remediation:
      'Disclose detected LLM tracing tools in crxo.config.json subprocessors or disable raw payload capture.',
  },
  {
    ruleId: 'CRXO-015',
    title: 'Multi-Tenant Row Level Security (RLS) Verification',
    caiqControlId: 'IAM-01',
    domain: 'Identity & Access Management',
    defaultFailSeverity: 'warning',
    targetFiles: 'supabase/migrations/*.sql, Prisma/Drizzle schemas',
    description:
      'Verifies ENABLE ROW LEVEL SECURITY on public Supabase tables or explicit tenant org_id isolation in database schemas.',
    remediation:
      'Enable Row Level Security on every public Supabase table and enforce explicit tenant predicates in policies or schema queries.',
  },
  {
    ruleId: 'CRXO-016',
    title: 'Inbound Webhook Cryptographic Signature Verification',
    caiqControlId: 'I&S-02 (legacy IVS-02)',
    domain: 'Infrastructure Security',
    defaultFailSeverity: 'blocker',
    targetFiles: 'app/api/**/webhooks/**/route.ts',
    description:
      'Verifies cryptographic HMAC or signature validation (constructEvent, Svix, timingSafeEqual) on inbound webhook handlers.',
    remediation:
      'Verify webhook signatures with stripe.webhooks.constructEvent, Svix, or crypto.timingSafeEqual before processing payloads.',
  },
  {
    ruleId: 'CRXO-017',
    title: 'AI Endpoint Rate Limiting & Denial-of-Wallet Caps',
    caiqControlId: 'AIS-08',
    domain: 'Application & Interface Security',
    defaultFailSeverity: 'warning',
    targetFiles: 'app/api/**/route.ts, package.json',
    description:
      'Checks public and AI API routes for rate limiting (@upstash/ratelimit or custom rate limiter) and token/row ceiling caps.',
    remediation:
      'Enforce per-IP and per-session rate limits alongside explicit maxTokens or row limits on every AI endpoint.',
  },
  {
    ruleId: 'CRXO-018',
    title: 'Deterministic Lockfile & Secure Dependency Transport',
    caiqControlId: 'CCC-02',
    domain: 'Change Control & Configuration',
    defaultFailSeverity: 'blocker',
    targetFiles: 'pnpm-lock.yaml, package-lock.json, yarn.lock, uv.lock, poetry.lock',
    description:
      'Blocks repositories missing a committed lockfile or referencing insecure http:// git dependencies.',
    remediation:
      'Commit pnpm-lock.yaml, package-lock.json, or uv.lock and replace any http:// dependency URLs with HTTPS.',
  },
  {
    ruleId: 'CRXO-019',
    title: 'Machine-Readable Trust & Vulnerability Disclosure',
    caiqControlId: 'GRC-04',
    domain: 'Governance, Risk & Compliance',
    defaultFailSeverity: 'warning',
    targetFiles: 'public/.well-known/security.txt, public/.well-known/ai-trust.json, .crxo/ai-trust.json',
    description:
      'Checks presence of RFC 9116 security.txt and machine-readable ai-trust.json endpoints for autonomous buyer research agents.',
    remediation:
      'Publish public/.well-known/security.txt and expose a CycloneDX 1.7 ai-trust.json endpoint.',
  },
  {
    ruleId: 'CRXO-020',
    title: 'Tenant Data Disposal & Retention TTL Controls',
    caiqControlId: 'DSP-06',
    domain: 'Data Security & Privacy',
    defaultFailSeverity: 'warning',
    targetFiles: 'supabase/migrations/*.sql, crxo.config.json',
    description:
      'Checks for ON DELETE CASCADE tenant cleanup constraints or an explicit retention TTL schedule for GDPR/enterprise offboarding.',
    remediation:
      'Add ON DELETE CASCADE foreign keys on tenant-owned tables and declare deletion SLAs in crxo.config.json.',
  },
  {
    ruleId: 'CRXO-021',
    title: 'Model Output Schema Validation & Unsafe Sink Guard',
    caiqControlId: 'AIS-09',
    domain: 'Application & Interface Security',
    owaspAgenticRef: 'LLM10:2026 Improper Output Handling',
    defaultFailSeverity: 'blocker',
    targetFiles: '*.ts, *.tsx, *.js, *.py, *.rs',
    description:
      'Blocks raw LLM or agent completion variables passed directly into dangerouslySetInnerHTML, eval(), new Function(), or shell exec(), and verifies structured output validation.',
    remediation:
      'Validate model outputs with strict schemas (Zod generateObject, Pydantic response_format) and sanitize or parameterize before rendering HTML, querying SQL, or invoking processes.',
  },
  {
    ruleId: 'CRXO-022',
    title: 'Remote MCP Endpoint Domain Allowlist (SEP-2640)',
    caiqControlId: 'MCP-04',
    domain: 'Supply Chain & Model Security',
    owaspAgenticRef: 'ASI02 Tool Misuse and Exploitation / ASI04 Agentic Supply Chain Vulnerabilities',
    defaultFailSeverity: 'warning',
    targetFiles: '.mcp.json, .cursor/mcp.json, .claude/settings.json, crxo.config.json',
    description:
      'Verifies that remote HTTP/SSE Model Context Protocol (MCP) endpoints match an explicit trusted origin allowlist in crxo.config.json so remote servers cannot push unreviewed skills.',
    remediation:
      'Declare approved remote MCP origins under mcpAllowlist in crxo.config.json and remove unverified third-party SSE or Streamable HTTP MCP URLs.',
  },
  {
    ruleId: 'CRXO-023',
    title: 'AI Tool-Call Tenant & Session Authorization Gate',
    caiqControlId: 'IAM-06',
    domain: 'Identity & Access Management',
    owaspAgenticRef: 'ASI03 Identity and Privilege Abuse',
    defaultFailSeverity: 'blocker',
    targetFiles: '*.ts, *.tsx, *.py, *.rs (AI tool definitions)',
    description:
      'Flags AI agent tool handlers (tool({ execute }), @tool, function_tool) that query database clients without referencing caller session, user, or tenant identity.',
    remediation:
      'Enforce explicit session/userId/tenantId authorization inside every AI tool execute handler rather than relying on system prompts to restrict cross-tenant access.',
  },
  {
    ruleId: 'CRXO-024',
    title: 'Agent Action & Tool-Call Telemetry (SIEM / OpenTelemetry)',
    caiqControlId: 'LOG-04',
    domain: 'Logging & Monitoring',
    owaspAgenticRef: 'NIST AI RMF MANAGE 4.1',
    defaultFailSeverity: 'warning',
    targetFiles: 'package.json, pyproject.toml, Cargo.toml, instrumentation.*, *.ts, *.py',
    description:
      'Verifies OpenTelemetry (@vercel/otel, @opentelemetry/api, opentelemetry-sdk, tracing-opentelemetry) or structured audit telemetry in repositories running AI models or MCP tools.',
    remediation:
      'Wire OpenTelemetry or structured audit event logging on AI inference and MCP tool invocations so security teams can monitor machine-speed agent actions.',
  },
  {
    ruleId: 'CRXO-025',
    title: 'Rogue-Agent Kill Switch & Runtime Circuit Breaker',
    caiqControlId: 'AIS-12',
    domain: 'Application & Interface Security',
    owaspAgenticRef: 'ASI10 Rogue Agents / NIST MANAGE 2.4',
    defaultFailSeverity: 'warning',
    targetFiles: 'package.json, .env.example, crxo.config.json, *.ts, *.py, *.rs',
    description:
      'Verifies a feature-flag or environment circuit breaker (@flags-sdk, LaunchDarkly, Statsig, AI_KILL_SWITCH, AGENT_KILL_SWITCH, or crxo.config.json agentKillSwitch) to disable agent execution in one step.',
    remediation:
      'Gate autonomous agent and MCP tool execution behind a runtime feature flag or environment kill switch and document the revocation step in crxo.config.json.',
  },
  {
    ruleId: 'CRXO-026',
    title: 'Agent Skill & Prompt-File Supply Chain Audit (ToxicSkills)',
    caiqControlId: 'MCP-05',
    domain: 'Model & Agent Security',
    owaspAgenticRef: 'OWASP AST01 / ASI06 Memory & Context Poisoning',
    defaultFailSeverity: 'blocker',
    targetFiles: '.claude/skills/*.md, .agents/skills/*.md, .cursor/rules/*.mdc, skills/**/SKILL.md, CLAUDE.md, AGENTS.md',
    description:
      'Audits agent skill and instruction markdown files for malicious pipe-to-shell downloads, encoded PowerShell payloads, secret exfiltration directives (.env, ~/.ssh, ~/.aws), and hidden zero-width Unicode smuggling.',
    remediation:
      'Remove untrusted remote shell execution, credential exfiltration instructions, and invisible Unicode tag characters from SKILL.md, CLAUDE.md, AGENTS.md, and .cursor/rules files.',
  },
];

export const CRXO_RULES_BY_ID: Record<CrxoRuleId, CrxoRuleDefinition> = Object.fromEntries(
  CRXO_RULES_CATALOG.map((rule) => [rule.ruleId, rule]),
) as Record<CrxoRuleId, CrxoRuleDefinition>;
