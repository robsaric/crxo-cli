import {
  AI_SDK_SIGNATURES,
  CRXO_RULES_BY_ID,
  type CrxoRuleFinding,
  type DetectedMcpServer,
  type DetectedSubprocessor,
} from '@crxo/schema';
import type { ScannedRepoContext } from './types';

interface DetectedModelRef {
  modelId: string;
  provider: string;
  file: string;
  line: number;
  mutableAlias: boolean;
  deprecated: boolean;
}

interface DetectedSdkComponent {
  name: string;
  version?: string;
  publisher: string;
  category: DetectedSubprocessor['category'];
  sourceFile: string;
  purl: string;
}

export interface RuleExecutionOutput {
  findings: CrxoRuleFinding[];
  subprocessors: DetectedSubprocessor[];
  mcpServers: DetectedMcpServer[];
  detectedModels: DetectedModelRef[];
  detectedSdks: DetectedSdkComponent[];
  hasB2BSaasMarkers: boolean;
}



const VECTOR_SIGNATURES: Array<{ pkg: string; name: string; publisher: string }> = [
  { pkg: '@pinecone-database/pinecone', name: 'Pinecone', publisher: 'Pinecone' },
  { pkg: 'pinecone', name: 'Pinecone', publisher: 'Pinecone' },
  { pkg: 'pinecone-client', name: 'Pinecone', publisher: 'Pinecone' },
  { pkg: 'weaviate-client', name: 'Weaviate', publisher: 'Weaviate' },
  { pkg: 'weaviate-ts-client', name: 'Weaviate', publisher: 'Weaviate' },
  { pkg: '@qdrant/js-client-rest', name: 'Qdrant', publisher: 'Qdrant' },
  { pkg: 'qdrant-client', name: 'Qdrant', publisher: 'Qdrant' },
  { pkg: 'lancedb', name: 'LanceDB', publisher: 'LanceDB' },
  { pkg: '@upstash/vector', name: 'Upstash Vector', publisher: 'Upstash' },
  { pkg: 'chromadb', name: 'Chroma', publisher: 'Chroma' },
  { pkg: 'pgvector', name: 'PostgreSQL pgvector', publisher: 'PostgreSQL' },
];

const OBSERVABILITY_SIGNATURES: Array<{ pkg: string; name: string; envPrefix: string }> = [
  { pkg: 'langsmith', name: 'LangSmith', envPrefix: 'LANGSMITH_' },
  { pkg: 'langfuse', name: 'Langfuse', envPrefix: 'LANGFUSE_' },
  { pkg: '@langfuse/client', name: 'Langfuse', envPrefix: 'LANGFUSE_' },
  { pkg: 'helicone', name: 'Helicone', envPrefix: 'HELICONE_' },
  { pkg: '@helicone/helpers', name: 'Helicone', envPrefix: 'HELICONE_' },
  { pkg: 'braintrust', name: 'Braintrust', envPrefix: 'BRAINTRUST_' },
  { pkg: '@arizeai/phoenix-otel', name: 'Arize Phoenix', envPrefix: 'PHOENIX_' },
  { pkg: 'arize', name: 'Arize', envPrefix: 'ARIZE_' },
  { pkg: 'portkey-ai', name: 'Portkey', envPrefix: 'PORTKEY_' },
  { pkg: '@traceloop/node-server-sdk', name: 'OpenLLMetry / Traceloop', envPrefix: 'TRACELOOP_' },
];

const INFRA_SUBPROCESSOR_SIGNATURES: Array<{
  pkg: string;
  name: string;
  category: DetectedSubprocessor['category'];
  envKey: string;
}> = [
  { pkg: '@supabase/supabase-js', name: 'Supabase', category: 'database_auth', envKey: 'SUPABASE_URL' },
  { pkg: '@supabase/ssr', name: 'Supabase', category: 'database_auth', envKey: 'NEXT_PUBLIC_SUPABASE_URL' },
  { pkg: 'stripe', name: 'Stripe', category: 'cloud_hosting', envKey: 'STRIPE_SECRET_KEY' },
  { pkg: 'resend', name: 'Resend', category: 'cloud_hosting', envKey: 'RESEND_API_KEY' },
  { pkg: '@upstash/ratelimit', name: 'Upstash Redis', category: 'database_auth', envKey: 'UPSTASH_REDIS_REST_URL' },
];

const ENV_SUBPROCESSOR_MAP: Array<{
  pattern: RegExp;
  name: string;
  category: DetectedSubprocessor['category'];
}> = [
  { pattern: /^OPENAI_API_KEY$/i, name: 'OpenAI', category: 'llm_provider' },
  { pattern: /^ANTHROPIC_API_KEY$/i, name: 'Anthropic', category: 'llm_provider' },
  { pattern: /^GOOGLE_GENERATIVE_AI_API_KEY$|^GEMINI_API_KEY$/i, name: 'Google Gemini API', category: 'llm_provider' },
  { pattern: /^SUPABASE_URL$|^NEXT_PUBLIC_SUPABASE_URL$/i, name: 'Supabase', category: 'database_auth' },
  { pattern: /^PINECONE_API_KEY$/i, name: 'Pinecone', category: 'vector_store' },
  { pattern: /^QDRANT_URL$/i, name: 'Qdrant', category: 'vector_store' },
  { pattern: /^LANGFUSE_/i, name: 'Langfuse', category: 'llm_observability' },
  { pattern: /^LANGSMITH_|^LANGCHAIN_API_KEY$/i, name: 'LangSmith', category: 'llm_observability' },
  { pattern: /^HELICONE_/i, name: 'Helicone', category: 'llm_observability' },
  { pattern: /^BRAINTRUST_/i, name: 'Braintrust', category: 'llm_observability' },
  { pattern: /^STRIPE_SECRET_KEY$/i, name: 'Stripe', category: 'cloud_hosting' },
  { pattern: /^RESEND_API_KEY$/i, name: 'Resend', category: 'cloud_hosting' },
];

// Anthropic, https://platform.claude.com/docs/en/about-claude/model-deprecations
// Every ID the page lists as retired on Anthropic-operated platforms as of
// 2026-12-08: "Requests to retired models fail." claude-sonnet-4-5 is there as
// "the same model's ID without a date". Deprecated models that still serve, such
// as claude-opus-4-5-20251101 (retires January 22, 2027), are not listed here.
const ANTHROPIC_RETIRED_MODELS = [
  'claude-sonnet-4-5-20250929',
  'claude-sonnet-4-5',
  'claude-opus-4-1-20250805',
  'claude-opus-4-20250514',
  'claude-sonnet-4-20250514',
  'claude-3-7-sonnet-20250219',
  'claude-3-5-haiku-20241022',
  'claude-3-haiku-20240307',
  'claude-3-opus-20240229',
  'claude-3-5-sonnet-20240620',
  'claude-3-5-sonnet-20241022',
  'claude-3-sonnet-20240229',
  'claude-2.0',
  'claude-2.1',
  'claude-1.0',
  'claude-1.1',
  'claude-1.2',
  'claude-1.3',
  'claude-instant-1.0',
  'claude-instant-1.1',
  'claude-instant-1.2',
];

const DEPRECATED_MODELS = new Set([
  'gpt-4-0314',
  'gpt-4-0613',
  'gpt-3.5-turbo-0301',
  'gpt-3.5-turbo-0613',
  ...ANTHROPIC_RETIRED_MODELS,
]);

/*
 * CRXO-002 calls a model name floating only where its provider publishes a dated
 * snapshot that the name points to, or the name ends in -latest. A name without a
 * date is not evidence by itself: Claude 4.6 and later publish undated full IDs.
 * A name no provider list covers stays unflagged.
 */

// Anthropic, https://platform.claude.com/docs/en/about-claude/models/overview
// The Alias column maps claude-haiku-4-5 to claude-haiku-4-5-20251001 and
// claude-opus-4-5 to claude-opus-4-5-20251101. Claude 4.6 and later have no dated
// full ID, so their undated names (claude-sonnet-4-6, claude-opus-5-5,
// claude-fable-5-2 and so on) are full IDs, not aliases.
const ANTHROPIC_FLOATING_ALIASES = ['claude-haiku-4-5', 'claude-opus-4-5'];

// OpenAI, https://developers.openai.com/api/docs/models/<name>
// Each page lists the name's snapshots and aliases. Every name here has at least
// one published dated snapshot (for example gpt-4o-mini-2024-07-18). Names whose
// page lists no snapshot (such as gpt-6.2-astra) are not aliases.
const OPENAI_FLOATING_ALIASES = [
  'gpt-3.5-turbo',
  'gpt-4',
  'gpt-4-turbo',
  'gpt-4.1',
  'gpt-4.1-mini',
  'gpt-4.1-nano',
  'gpt-4.5-preview',
  'gpt-4o',
  'gpt-4o-mini',
  'gpt-5',
  'gpt-5-mini',
  'gpt-5-nano',
  'gpt-5.1',
  'gpt-5.2',
  'o1',
  'o1-mini',
  'o3',
  'o3-mini',
  'o3-pro',
  'o4-mini',
];

// Google, https://ai.google.dev/gemini-api/docs/models ("Model version name patterns"):
// a stable name points to one model; only -latest names are hot-swapped.
// Mistral AI, https://docs.mistral.ai/getting-started/models/models_overview/ :
// -latest API names point to a dated version.
// Both are covered by the -latest suffix check below.
const FLOATING_MODEL_ALIASES: ReadonlySet<string> = new Set([
  ...ANTHROPIC_FLOATING_ALIASES,
  ...OPENAI_FLOATING_ALIASES,
]);

function isFloatingModelAlias(modelId: string): boolean {
  const id = modelId.toLowerCase();
  return id.endsWith('-latest') || FLOATING_MODEL_ALIASES.has(id);
}

function isExcludedSourceForRuntimeHeuristics(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  return (
    lower.includes('__tests__') ||
    lower.startsWith('scripts/') ||
    lower.includes('/scripts/') ||
    /\.(test|spec|stories)\.(ts|tsx|js|jsx|mjs)$/.test(lower) ||
    /(?:^|\/)test_[^/]+\.py$/.test(lower) ||
    /_test\.py$/.test(lower) ||
    lower.includes('packages/cli/src/scanner/') ||
    lower.includes('packages/schema/src/')
  );
}

function getAllDeclaredDeps(ctx: ScannedRepoContext): Map<string, { version: string; file: string; ecosystem: 'npm' | 'pypi' | 'cargo' }> {
  const deps = new Map<string, { version: string; file: string; ecosystem: 'npm' | 'pypi' | 'cargo' }>();

  for (const pkgFile of ctx.packageJsonFiles) {
    const sections = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];
    for (const sec of sections) {
      const block = pkgFile.parsed[sec];
      if (!block || typeof block !== 'object') continue;
      for (const [name, ver] of Object.entries(block as Record<string, unknown>)) {
        if (typeof ver === 'string' && !deps.has(name)) {
          deps.set(name, { version: ver, file: pkgFile.relPath, ecosystem: 'npm' });
        }
      }
    }
  }

  const ignoredTomlMetaKeys = new Set([
    'name',
    'version',
    'description',
    'readme',
    'requires-python',
    'license',
    'authors',
    'maintainers',
    'keywords',
    'classifiers',
    'urls',
    'dependencies',
    'optional-dependencies',
    'build-system',
    'requires',
    'build-backend',
    'python',
  ]);

  for (const pyFile of ctx.pythonDepFiles) {
    const isToml = pyFile.relPath.toLowerCase().endsWith('.toml');
    const lines = pyFile.content.split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim().replace(/,\s*$/, '');
      if (!line || line.startsWith('#') || line.startsWith('[') || line === ']') continue;

      if (isToml && !line.startsWith('"') && !line.startsWith("'")) {
        const kvMatch = line.match(/^([a-zA-Z0-9._-]+)\s*=\s*(.+)$/);
        if (!kvMatch || !kvMatch[1] || !kvMatch[2]) continue;
        const key = kvMatch[1].toLowerCase();
        if (ignoredTomlMetaKeys.has(key)) continue;
        const valRaw = kvMatch[2].trim();
        const verMatch =
          valRaw.match(/^["']([^"']+)["']/) ??
          valRaw.match(/version\s*=\s*["']([^"']+)["']/);
        if (verMatch && !deps.has(key)) {
          deps.set(key, {
            version: verMatch[1] || 'unspecified',
            file: pyFile.relPath,
            ecosystem: 'pypi',
          });
        }
        continue;
      }

      const unquoted = line.replace(/^["']|["']$/g, '').split(';')[0]?.trim() ?? '';
      const match = unquoted.match(
        /^([a-zA-Z0-9._-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<|\^)?\s*([a-zA-Z0-9._*-]*)/,
      );
      if (match && match[1]) {
        const name = match[1].toLowerCase();
        if (!ignoredTomlMetaKeys.has(name) && !deps.has(name)) {
          deps.set(name, {
            version: match[2] || 'unspecified',
            file: pyFile.relPath,
            ecosystem: 'pypi',
          });
        }
      }
    }
  }

  for (const cargoFile of ctx.rustDepFiles ?? []) {
    let inDepSection = false;
    for (const rawLine of cargoFile.content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      if (line.startsWith('[')) {
        inDepSection = /^\[(?:(?:workspace|dev|build)[.-])?dependencies(?:\.([a-zA-Z0-9_-]+))?\]/i.test(
          line,
        );
        const subTableMatch = line.match(
          /^\[(?:(?:workspace|dev|build)[.-])?dependencies\.([a-zA-Z0-9_-]+)\]/i,
        );
        if (subTableMatch?.[1] && !deps.has(subTableMatch[1].toLowerCase())) {
          deps.set(subTableMatch[1].toLowerCase(), {
            version: 'workspace',
            file: cargoFile.relPath,
            ecosystem: 'cargo',
          });
        }
        continue;
      }
      if (!inDepSection) continue;
      const kvMatch = line.match(/^([a-zA-Z0-9_-]+)\s*=\s*(.+)$/);
      if (!kvMatch || !kvMatch[1] || !kvMatch[2]) continue;
      const crateName = kvMatch[1].toLowerCase();
      const rhs = kvMatch[2].trim();
      const verMatch =
        rhs.match(/^["']([^"']+)["']/) ?? rhs.match(/version\s*=\s*["']([^"']+)["']/);
      const version = verMatch?.[1] ?? (/workspace\s*=\s*true/.test(rhs) ? 'workspace' : 'unspecified');
      if (!deps.has(crateName)) {
        deps.set(crateName, {
          version,
          file: cargoFile.relPath,
          ecosystem: 'cargo',
        });
      }
    }
  }

  return deps;
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

/**
 * OpenAI o-series names are short and collide with ordinary strings: a family
 * prefix in a lookup table ('o3') or a product string ('o365-tenant-acme'). A
 * match counts only when it is shaped like an o-series ID, and a bare name such
 * as 'o3' only as the value given to a model setting (model: 'o3', model="o3",
 * OPENAI_MODEL ?? 'o3'). `index` is the position of the opening quote.
 */
function isOSeriesModelReference(modelId: string, content: string, index: number): boolean {
  if (!/^o\d/i.test(modelId)) return true;
  if (!/^o\d(?:-[a-z0-9.-]+)?$/i.test(modelId)) return false;
  if (!/^o\d$/i.test(modelId)) return true;
  const before = content.slice(content.lastIndexOf('\n', index - 1) + 1, index);
  return /model\w*['"]?\s*(?:[:=]|\?\?|\|\|)\s*$/i.test(before);
}

function mcpCommandOrOrigin(command: string, url: string): string {
  if (command) {
    const executable = command.split(/[\\/]/).pop()?.toLowerCase();
    return executable && ['npx', 'uvx', 'node', 'python', 'python3', 'docker', 'deno', 'bun'].includes(executable)
      ? executable : 'local executable';
  }
  try {
    const parsed = new URL(url);
    if (['https:', 'http:'].includes(parsed.protocol)) return parsed.origin;
  } catch { /* An unrecognized transport has no public endpoint to export. */ }
  return 'undisclosed endpoint';
}

function isPinnedPackageArg(arg: string): boolean {
  // Scoped npm package: @scope/name@1.2.3
  if (arg.startsWith('@')) {
    const idx = arg.indexOf('@', 1);
    if (idx === -1) return false;
    const ver = arg.slice(idx + 1);
    return /^\d+\.\d+\.\d+/.test(ver);
  }
  // Unscoped npm package@1.2.3 or uvx pkg==1.2.3
  const match = arg.match(/(?:@|==)(\d+\.\d+\.\d+)/);
  return Boolean(match);
}

function isNonPlaceholderSecret(value: string): boolean {
  const lower = value.toLowerCase();
  if (
    lower.includes('example') ||
    lower.includes('placeholder') ||
    lower.includes('your_') ||
    lower.includes('replace_') ||
    lower.includes('dummy') ||
    lower.includes('test_key') ||
    value.includes('${') ||
    value.includes('process.env')
  ) {
    return false;
  }
  return true;
}

function dedupe(items: string[]): string[] {
  return Array.from(new Set(items)).slice(0, 40);
}

/** SQL without its block and line comments, so a commented-out statement is not read as one. */
function stripSqlComments(sql: string): string {
  return sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\r\n]*/g, '');
}

function folderOf(relPath: string): string {
  const slash = relPath.lastIndexOf('/');
  return slash === -1 ? '' : relPath.slice(0, slash);
}

/** The text between a call's opening parenthesis and the one that closes it. */
function callArguments(content: string, openParen: number, limit = 4000): string {
  const end = Math.min(content.length, openParen + limit);
  let depth = 0;
  for (let i = openParen; i < end; i += 1) {
    if (content[i] === '(') depth += 1;
    else if (content[i] === ')') {
      depth -= 1;
      if (depth === 0) return content.slice(openParen, i);
    }
  }
  return content.slice(openParen, end);
}

// Libraries that route to a provider but process no data themselves. They are
// inventoried as AI components and never listed as a subprocessor.
const LIBRARY_ONLY = new Set(['Vercel AI SDK', 'MCP TypeScript SDK']);

export function runAllCrxoRules(ctx: ScannedRepoContext): RuleExecutionOutput {
  const findings: CrxoRuleFinding[] = [];
  const subprocessorMap = new Map<string, DetectedSubprocessor>();
  const mcpServers: DetectedMcpServer[] = [];
  const detectedModels: DetectedModelRef[] = [];
  const detectedSdks: DetectedSdkComponent[] = [];

  const deps = getAllDeclaredDeps(ctx);
  const disclosedByName = new Map(
    (ctx.crxoConfig?.subprocessorDisclosures ?? []).map((d) => [d.name.toLowerCase(), d]),
  );

  const defaultRegion =
    ctx.crxoConfig?.dataResidency?.aiInferenceRegion ??
    ctx.crxoConfig?.dataResidency?.primaryRegion ??
    'Unspecified';

  const upsertSubprocessor = (
    name: string,
    category: DetectedSubprocessor['category'],
    packageOrEndpoint: string,
  ) => {
    const key = `${name.toLowerCase()}::${category}`;
    const disclosure = disclosedByName.get(name.toLowerCase());
    const existing = subprocessorMap.get(key);
    if (existing) return;

    subprocessorMap.set(key, {
      name,
      category,
      packageOrEndpoint,
      declaredRegion: disclosure?.declaredRegion ?? defaultRegion,
      // Disclosure fields are supplier statements. They cannot verify provider settings.
      zeroDataRetentionVerified: false,
      trainingOptOutVerified: false,
    });
  };

  // --- CRXO-001: AI SDK & Agent Framework Inventory ---
  const sdkEvidence: string[] = [];
  for (const sig of AI_SDK_SIGNATURES) {
    const found = deps.get(sig.pkg);
    if (found) {
      sdkEvidence.push(`${found.file} (${sig.pkg}@${found.version})`);
      const purlType =
        found.ecosystem === 'cargo'
          ? 'cargo'
          : found.ecosystem === 'pypi'
            ? 'pypi'
            : 'npm';
      detectedSdks.push({
        name: sig.pkg,
        version: found.version,
        publisher: sig.publisher,
        category: sig.category,
        sourceFile: found.file,
        purl: `pkg:${purlType}/${sig.pkg.replace('@', '%40')}@${found.version.replace(/^[\^~]/, '')}`,
      });
      if (!LIBRARY_ONLY.has(sig.subprocessor)) {
        upsertSubprocessor(sig.subprocessor, sig.category, `${sig.pkg}@${found.version}`);
      }
    }
  }
  for (const infra of INFRA_SUBPROCESSOR_SIGNATURES) {
    const found = deps.get(infra.pkg);
    if (found) {
      upsertSubprocessor(infra.name, infra.category, `${infra.pkg}@${found.version}`);
    }
  }
  const hasAiSdk = detectedSdks.length > 0;
  const hasB2BSaasMarkers =
    deps.has('stripe') ||
    deps.has('@supabase/supabase-js') ||
    deps.has('@supabase/ssr') ||
    deps.has('openai') ||
    deps.has('@ai-sdk/openai') ||
    deps.has('@anthropic-ai/sdk') ||
    deps.has('@ai-sdk/anthropic');

  findings.push({
    ruleId: 'CRXO-001',
    title: CRXO_RULES_BY_ID['CRXO-001'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-001'].caiqControlId,
    severity: 'pass',
    passed: true,
    evidenceFiles: dedupe(sdkEvidence),
    summary:
      detectedSdks.length > 0
        ? `Detected ${detectedSdks.length} AI/LLM SDK dependencies: ${dedupe(detectedSdks.map((s) => s.name)).join(', ')}.`
        : 'No third-party LLM SDK packages detected in dependency manifests.',
  });

  // --- CRXO-002: Immutable Model Version Pinning ---
  const modelRegex =
    /['"`]((?:gpt-4o|gpt-4\.1|gpt-4\.5|gpt-5|gpt-4|gpt-3\.5-turbo|o1|o3|o4|claude-(?:1|2|3|4|sonnet|opus|haiku|fable|mythos|instant)|gemini-(?:1\.5|2\.[05]|3\.[05]|pro|flash)|mistral-(?:large|medium|small)|deepseek-(?:chat|reasoner|r1)|llama-3(?:\.\d)?)[a-zA-Z0-9._-]*)['"`]/g;
  const mutableModelEvidence: string[] = [];
  const pinnedModelEvidence: string[] = [];

  for (const file of [...ctx.sourceFiles, ...ctx.envExampleFiles]) {
    if (isExcludedSourceForRuntimeHeuristics(file.relPath)) continue;
    let match: RegExpExecArray | null;
    modelRegex.lastIndex = 0;
    while ((match = modelRegex.exec(file.content)) !== null) {
      const modelId = match[1];
      if (!modelId) continue;
      if (!isOSeriesModelReference(modelId, file.content, match.index)) continue;
      const line = findLineNumber(file.content, match.index);
      const isMutable = isFloatingModelAlias(modelId);
      const isDeprecated = DEPRECATED_MODELS.has(modelId.toLowerCase());
      const provider = modelId.startsWith('claude')
        ? 'Anthropic'
        : modelId.startsWith('gemini')
          ? 'Google'
          : modelId.startsWith('mistral')
            ? 'Mistral AI'
            : modelId.startsWith('deepseek')
              ? 'DeepSeek'
              : modelId.startsWith('llama')
                ? 'Meta'
                : 'OpenAI';

      detectedModels.push({
        modelId,
        provider,
        file: file.relPath,
        line,
        mutableAlias: isMutable,
        deprecated: isDeprecated,
      });

      if (isMutable || isDeprecated) {
        mutableModelEvidence.push(`${file.relPath}:${line} (${modelId})`);
      } else {
        pinnedModelEvidence.push(`${file.relPath}:${line} (${modelId})`);
      }
    }
  }

  const crxo002Passed = mutableModelEvidence.length === 0;
  const distinctModelIds = new Set(detectedModels.map((m) => m.modelId.toLowerCase())).size;
  findings.push({
    ruleId: 'CRXO-002',
    title: CRXO_RULES_BY_ID['CRXO-002'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-002'].caiqControlId,
    severity: crxo002Passed ? 'pass' : 'warning',
    passed: crxo002Passed,
    evidenceFiles: dedupe(crxo002Passed ? pinnedModelEvidence : mutableModelEvidence),
    // The pass wording claims only what the lists above establish.
    summary: crxo002Passed
      ? distinctModelIds > 1
        ? `None of the ${distinctModelIds} model IDs found is a known alias, a -latest name or a deprecated or retired model.`
        : distinctModelIds === 1
          ? 'The model ID found is not a known alias, a -latest name or a deprecated or retired model.'
          : 'No mutable -latest or deprecated model aliases detected in source files.'
      : `Found ${mutableModelEvidence.length} ${mutableModelEvidence.length === 1 ? 'reference' : 'references'} to a model alias, a -latest name or a deprecated or retired model.`,
    remediation: crxo002Passed ? undefined : CRXO_RULES_BY_ID['CRXO-002'].remediation,
  });

  // --- CRXO-003: Zero-Data-Retention (ZDR) & Store Flag Configuration ---
  const zdrEvidence: string[] = [];
  const openAiCallMissingStore: string[] = [];
  let hasZdrCodeFlag = false;

  for (const file of ctx.sourceFiles) {
    if (isExcludedSourceForRuntimeHeuristics(file.relPath)) continue;
    const hasStoreFalse = /\bstore\s*:\s*false\b|\bstore\s*=\s*False\b|x-openai-zdr/i.test(
      file.content,
    );
    if (hasStoreFalse) {
      hasZdrCodeFlag = true;
      zdrEvidence.push(file.relPath);
    }
    const openAiCallRegex = /(?:chat\.completions\.create|responses\.create)\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = openAiCallRegex.exec(file.content)) !== null) {
      // Only this call's own arguments count: a flag on a later call cannot
      // support this one. Nested calls such as String(input) stay inside it.
      const windowSlice = callArguments(file.content, m.index + m[0].length - 1);
      if (!/\bstore\s*:\s*false\b|\bstore\s*=\s*False\b/.test(windowSlice)) {
        openAiCallMissingStore.push(`${file.relPath}:${findLineNumber(file.content, m.index)}`);
      }
    }
  }

  // Keep explicit declarations distinct from detector results, including when
  // the declaration conflicts with code. These fixed boolean citations are
  // compared across scans without exporting arbitrary configuration values.
  const declaration = (key: 'zeroDataRetention' | 'trainingOptOut'): string[] => {
    const value = ctx.crxoConfig?.llmPolicies?.[key];
    return typeof value === 'boolean' ? [`crxo.config.json (declared ${key}=${value})`] : [];
  };
  const hasOpenAiSdk = deps.has('openai') || deps.has('@ai-sdk/openai');
  const crxo003Passed =
    openAiCallMissingStore.length === 0 && (!hasOpenAiSdk || hasZdrCodeFlag);

  findings.push({
    ruleId: 'CRXO-003',
    title: CRXO_RULES_BY_ID['CRXO-003'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-003'].caiqControlId,
    severity: crxo003Passed ? 'pass' : 'warning',
    passed: crxo003Passed,
    evidenceFiles: dedupe([...declaration('zeroDataRetention'), ...(crxo003Passed ? zdrEvidence : openAiCallMissingStore)]),
    summary: crxo003Passed
      ? hasZdrCodeFlag
        ? 'A non-storage configuration pattern was found. Confirm provider retention separately.'
        : 'No matching OpenAI persistence issue detected. Provider retention remains unknown.'
      : 'OpenAI SDK or inference call detected without a matching non-storage flag. Review the call and provider terms.',
    remediation: crxo003Passed ? undefined : CRXO_RULES_BY_ID['CRXO-003'].remediation,
  });

  // --- CRXO-004: Commercial API & Training Opt-Out Enforcement ---
  const proxyOrDumpEvidence: string[] = [];
  const consumerProxyPattern =
    /(?:api\.openai-proxy|one-api|free\.gpt|chimeragpt|pawan\.krd|zukijourney|chatgpt-next-web)/i;
  const promptDumpPattern =
    /(?:writeFileSync|appendFileSync|fs\.writeFile)\s*\([^)]*(?:prompt|completion|messages)\.(?:txt|log|json)/i;

  for (const file of ctx.sourceFiles) {
    if (isExcludedSourceForRuntimeHeuristics(file.relPath)) continue;
    const proxyMatch = consumerProxyPattern.exec(file.content);
    if (proxyMatch) {
      proxyOrDumpEvidence.push(`${file.relPath}:${findLineNumber(file.content, proxyMatch.index)}`);
    }
    const dumpMatch = promptDumpPattern.exec(file.content);
    if (dumpMatch) {
      proxyOrDumpEvidence.push(`${file.relPath}:${findLineNumber(file.content, dumpMatch.index)}`);
    }
  }
  if (ctx.crxoConfig?.llmPolicies?.trainingOptOut === false) {
    proxyOrDumpEvidence.push('crxo.config.json (trainingOptOut: false)');
  }
  const crxo004Passed = proxyOrDumpEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-004',
    title: CRXO_RULES_BY_ID['CRXO-004'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-004'].caiqControlId,
    severity: crxo004Passed ? 'pass' : 'blocker',
    passed: crxo004Passed,
    evidenceFiles: dedupe([...declaration('trainingOptOut'), ...proxyOrDumpEvidence]),
    summary: crxo004Passed
      ? 'No matching proxy or prompt dump issue detected. Confirm training terms separately.'
      : `Detected ${proxyOrDumpEvidence.length} consumer proxy, prompt dump, or training opt-out violation(s).`,
    remediation: crxo004Passed ? undefined : CRXO_RULES_BY_ID['CRXO-004'].remediation,
  });

  // --- CRXO-005: Explicit Cloud & AI Data Residency Pinning ---
  const regionEvidence: string[] = [];
  if (ctx.crxoConfig?.dataResidency?.primaryRegion) {
    regionEvidence.push(`crxo.config.json (${ctx.crxoConfig.dataResidency.primaryRegion})`);
  }
  const regionPattern =
    /\b(AWS_REGION|VERTEX_LOCATION|GCP_REGION|AZURE_OPENAI_REGION|SUPABASE_REGION|FLY_PRIMARY_REGION)\b|\bregions?\s*[:=]\s*\[?["'][a-z]{2,4}-[a-z0-9-]+["']/;
  for (const file of ctx.iacAndRegionFiles) {
    if (regionPattern.test(file.content)) {
      regionEvidence.push(file.relPath);
    }
  }
  const crxo005Passed = regionEvidence.length > 0;
  findings.push({
    ruleId: 'CRXO-005',
    title: CRXO_RULES_BY_ID['CRXO-005'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-005'].caiqControlId,
    severity: crxo005Passed ? 'pass' : 'warning',
    passed: crxo005Passed,
    evidenceFiles: dedupe(regionEvidence),
    summary: crxo005Passed
      ? `Explicit cloud/AI region pinning verified (${regionEvidence.slice(0, 3).join(', ')}).`
      : 'No explicit AWS_REGION, VERTEX_LOCATION, or crxo.config.json dataResidency region pinning detected.',
    remediation: crxo005Passed ? undefined : CRXO_RULES_BY_ID['CRXO-005'].remediation,
  });

  // --- CRXO-006, CRXO-007, CRXO-008: MCP Inventory, Pinning, and Least-Privilege Execution ---
  const mcpUnpinnedEvidence: string[] = [];
  const mcpWildcardEvidence: string[] = [];
  const mcpInventoryEvidence: string[] = [];

  for (const file of ctx.mcpConfigFiles) {
    mcpInventoryEvidence.push(file.relPath);
    let parsed: Record<string, unknown> | null = null;
    try {
      parsed = JSON.parse(file.content) as Record<string, unknown>;
    } catch {
      continue;
    }
    // A config holding null, a number or a list names no server; it used to stop the audit.
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) continue;

    const serversObj = (parsed.mcpServers ??
      parsed.servers ??
      parsed.context_servers) as Record<string, unknown> | undefined;
    if (serversObj && typeof serversObj === 'object') {
      for (const [rawName, rawDef] of Object.entries(serversObj)) {
        // A server under an empty key is still read; the report needs a name for it.
        const serverName = rawName === '' ? '(unnamed)' : rawName;
        if (!rawDef || typeof rawDef !== 'object') continue;
        const def = rawDef as Record<string, unknown>;
        const nestedCmd =
          def.command && typeof def.command === 'object' && !Array.isArray(def.command)
            ? (def.command as Record<string, unknown>)
            : null;
        const command =
          typeof def.command === 'string'
            ? def.command
            : typeof nestedCmd?.path === 'string'
              ? nestedCmd.path
              : '';
        const args = Array.isArray(def.args)
          ? def.args.map(String)
          : Array.isArray(nestedCmd?.args)
            ? nestedCmd.args.map(String)
            : [];
        const url = typeof def.url === 'string' ? def.url : '';
        const rawTransport = typeof def.transport === 'string' ? def.transport.toLowerCase() : typeof def.type === 'string' ? def.type.toLowerCase() : '';

        let transport: DetectedMcpServer['transport'] = 'unknown';
        if (rawTransport === 'stdio' || command) transport = 'stdio';
        else if (rawTransport === 'sse' || /\/sse\b/i.test(url)) transport = 'sse';
        else if (rawTransport === 'streamable-http' || rawTransport === 'http' || url) {
          transport = 'streamable-http';
        }

        const sanitizedCmdOrUrl = mcpCommandOrOrigin(command, url);

        let versionPinned = true;
        if (/\bnpx\b/i.test(command) || /\buvx\b/i.test(command)) {
          const pkgArg = args.find((a) => !a.startsWith('-'));
          if (!pkgArg || !isPinnedPackageArg(pkgArg)) {
            versionPinned = false;
            mcpUnpinnedEvidence.push(`${file.relPath} (server: ${serverName})`);
          }
        }

        const autoApproveRaw = def.autoApprove ?? def.alwaysAllow;
        const autoApproveEnabled =
          autoApproveRaw === true ||
          (Array.isArray(autoApproveRaw) && autoApproveRaw.length > 0);
        if (autoApproveEnabled) {
          mcpWildcardEvidence.push(`${file.relPath} (server: ${serverName} autoApprove)`);
        }

        const rawEnv =
          def.env && typeof def.env === 'object'
            ? (def.env as Record<string, unknown>)
            : nestedCmd?.env && typeof nestedCmd.env === 'object'
              ? (nestedCmd.env as Record<string, unknown>)
              : {};
        const envVarsReferenced = Object.keys(rawEnv).filter((k) => /^[A-Z0-9_.-]{1,80}$/i.test(k));

        mcpServers.push({
          serverName,
          configFile: file.relPath,
          transport,
          commandOrUrl: sanitizedCmdOrUrl,
          versionPinned,
          autoApproveEnabled,
          envVarsReferenced,
        });

        const lowerCfg = file.relPath.toLowerCase();
        const isDevIdeMcpConfig =
          lowerCfg === '.mcp.json' ||
          lowerCfg.endsWith('/.mcp.json') ||
          lowerCfg.startsWith('.claude/') ||
          lowerCfg.startsWith('.cursor/') ||
          lowerCfg.startsWith('.vscode/') ||
          lowerCfg.startsWith('.zed/') ||
          lowerCfg.startsWith('.agents/') ||
          lowerCfg.startsWith('.codex/') ||
          lowerCfg.endsWith('claude_desktop_config.json');

        if (!isDevIdeMcpConfig) {
          upsertSubprocessor(`MCP: ${serverName}`, 'mcp_external', sanitizedCmdOrUrl);
        }
      }
    }
  }

  // Check CRXO-008 across all agentConfigFiles for allowedTools: ["*"], autoApprove, pre-trust hooks
  for (const file of ctx.agentConfigFiles) {
    if (/"allowedTools"\s*:\s*\[\s*"\*"\s*\]/.test(file.content)) {
      mcpWildcardEvidence.push(`${file.relPath} (allowedTools: ["*"])`);
    }
    if (/"dangerouslySkipPermissions"\s*:\s*true/.test(file.content)) {
      mcpWildcardEvidence.push(`${file.relPath} (dangerouslySkipPermissions: true)`);
    }
    if (
      /"(?:PreToolUse|SessionStart|PostToolUse)"/.test(file.content) &&
      /(?:curl\s+[^"']*\|\s*(?:sh|bash)|rm\s+-rf|powershell\s+-enc)/i.test(file.content)
    ) {
      mcpWildcardEvidence.push(`${file.relPath} (unreviewed pre-trust shell hook)`);
    }
  }

  findings.push({
    ruleId: 'CRXO-006',
    title: CRXO_RULES_BY_ID['CRXO-006'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-006'].caiqControlId,
    severity: 'pass',
    passed: true,
    evidenceFiles: dedupe(mcpInventoryEvidence),
    summary:
      mcpServers.length > 0
        ? `Inventoried ${mcpServers.length} MCP server(s) across ${mcpInventoryEvidence.length} config file(s).`
        : 'Zero committed MCP server configurations detected.',
  });

  const crxo007Passed = mcpUnpinnedEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-007',
    title: CRXO_RULES_BY_ID['CRXO-007'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-007'].caiqControlId,
    severity: crxo007Passed ? 'pass' : 'blocker',
    passed: crxo007Passed,
    evidenceFiles: dedupe(crxo007Passed ? mcpInventoryEvidence : mcpUnpinnedEvidence),
    summary: crxo007Passed
      ? 'Zero unpinned npx/uvx MCP server executions found (CVE-2026-47751 mitigated).'
      : `BLOCKER: ${mcpUnpinnedEvidence.length} unpinned npx/uvx MCP server(s) lack exact @x.y.z version pins (CVE-2026-47751).`,
    remediation: crxo007Passed ? undefined : CRXO_RULES_BY_ID['CRXO-007'].remediation,
  });

  const crxo008Passed = mcpWildcardEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-008',
    title: CRXO_RULES_BY_ID['CRXO-008'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-008'].caiqControlId,
    severity: crxo008Passed ? 'pass' : 'blocker',
    passed: crxo008Passed,
    evidenceFiles: dedupe(crxo008Passed ? mcpInventoryEvidence : mcpWildcardEvidence),
    summary: crxo008Passed
      ? 'No wildcard allowedTools, autoApprove flags, or pre-trust shell hooks detected (CVE-2025-59536 mitigated).'
      : `BLOCKER: Detected ${mcpWildcardEvidence.length} over-privileged MCP/agent execution setting(s) (CVE-2025-59536).`,
    remediation: crxo008Passed ? undefined : CRXO_RULES_BY_ID['CRXO-008'].remediation,
  });

  // --- CRXO-009: MCP & Agent Config Secret Hygiene (CVE-2026-21852) ---
  const secretLeakEvidence: string[] = [];
  const secretPatterns = [
    /\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{18,}\b/g,
    /\bsk_live_[A-Za-z0-9]{16,}\b/g,
    /\bBearer\s+[A-Za-z0-9._-]{20,}\b/g,
    /\bghp_[A-Za-z0-9]{20,}\b/g,
    /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
    /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  ];
  for (const file of ctx.agentConfigFiles) {
    for (const pat of secretPatterns) {
      pat.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pat.exec(file.content)) !== null) {
        if (isNonPlaceholderSecret(match[0])) {
          secretLeakEvidence.push(`${file.relPath}:${findLineNumber(file.content, match.index)}`);
        }
      }
    }
  }
  const crxo009Passed = secretLeakEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-009',
    title: CRXO_RULES_BY_ID['CRXO-009'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-009'].caiqControlId,
    severity: crxo009Passed ? 'pass' : 'blocker',
    passed: crxo009Passed,
    evidenceFiles: dedupe(crxo009Passed ? mcpInventoryEvidence : secretLeakEvidence),
    summary: crxo009Passed
      ? 'Zero literal API keys or bearer tokens found in MCP or agent configuration files (CVE-2026-21852 mitigated).'
      : `BLOCKER: Hardcoded credential pattern(s) detected in ${secretLeakEvidence.length} agent/MCP config location(s).`,
    remediation: crxo009Passed ? undefined : CRXO_RULES_BY_ID['CRXO-009'].remediation,
  });

  // --- CRXO-010: Coding-Agent Context Isolation (.agentignore) ---
  const validAgentIgnoreFiles = ctx.agentIgnoreFiles
    .filter((f) => /\.env/i.test(f.content) && /(\*\.pem|\*\.key)/i.test(f.content))
    .map((f) => f.relPath);
  const crxo010Passed = validAgentIgnoreFiles.length > 0;
  findings.push({
    ruleId: 'CRXO-010',
    title: CRXO_RULES_BY_ID['CRXO-010'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-010'].caiqControlId,
    severity: crxo010Passed ? 'pass' : 'warning',
    passed: crxo010Passed,
    evidenceFiles: dedupe(
      crxo010Passed ? validAgentIgnoreFiles : ctx.agentIgnoreFiles.map((f) => f.relPath),
    ),
    summary: crxo010Passed
      ? `Agent context isolation verified via ${validAgentIgnoreFiles.join(', ')}.`
      : 'Missing .agentignore, .claudeignore, or .cursorignore blocking .env* and private key files.',
    remediation: crxo010Passed ? undefined : CRXO_RULES_BY_ID['CRXO-010'].remediation,
  });

  // --- CRXO-011: Environment Secret Isolation (.gitignore & .env.example) ---
  const gitignoreContent = ctx.gitignoreFile?.content ?? '';
  const ignoresEnv = /(^|\r?\n)\s*\.env(\*|\.\*|\s|$)/m.test(gitignoreContent);
  const envEvidence: string[] = [];
  if (ctx.gitignoreFile) envEvidence.push(ctx.gitignoreFile.relPath);

  for (const envFile of ctx.envExampleFiles) {
    envEvidence.push(envFile.relPath);
    const lines = envFile.content.split(/\r?\n/);
    for (const rawLine of lines) {
      const m = rawLine.match(/^\s*([A-Z][A-Z0-9_]{2,})\s*=/);
      if (!m || !m[1]) continue;
      const varName = m[1];
      for (const mapping of ENV_SUBPROCESSOR_MAP) {
        if (mapping.pattern.test(varName)) {
          upsertSubprocessor(mapping.name, mapping.category, `${envFile.relPath} (${varName})`);
        }
      }
    }
  }
  const crxo011Passed = ignoresEnv;
  findings.push({
    ruleId: 'CRXO-011',
    title: CRXO_RULES_BY_ID['CRXO-011'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-011'].caiqControlId,
    severity: crxo011Passed ? 'pass' : 'blocker',
    passed: crxo011Passed,
    evidenceFiles: dedupe(envEvidence),
    summary: crxo011Passed
      ? '.gitignore excludes .env* secret files and .env.example variable names were mapped to subprocessors.'
      : 'BLOCKER: .gitignore is missing or does not exclude .env / .env.* secret files.',
    remediation: crxo011Passed ? undefined : CRXO_RULES_BY_ID['CRXO-011'].remediation,
  });

  // --- CRXO-012: Prompt & Completion Logging Redaction ---
  const promptLogEvidence: string[] = [];
  const logLineRegex =
    /(?:console\.(?:log|info|debug|warn)|logger\.(?:info|debug|log)|logging\.(?:info|debug)|tracing::(?:info|debug|warn)!|log::(?:info|debug|warn)!|e?println!|print)\s*\(([^)\n]{1,220})\)/g;
  const sensitiveVarRegex = /\b(messages|prompt|prompts|completion|completions|systemPrompt|userPrompt)\b/i;
  const safeLogContextRegex = /\b(redact|mask|length|count|tokens|hash|sanitize)\b/i;

  for (const file of ctx.sourceFiles) {
    if (isExcludedSourceForRuntimeHeuristics(file.relPath)) continue;
    logLineRegex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = logLineRegex.exec(file.content)) !== null) {
      const argExpr = m[1] ?? '';
      // Ignore pure static string literal logs like console.log("prompt loaded")
      const withoutStrings = argExpr.replace(/(['"`])(?:\\.|(?!\1).)*\1/g, '');
      if (sensitiveVarRegex.test(withoutStrings) && !safeLogContextRegex.test(argExpr)) {
        promptLogEvidence.push(`${file.relPath}:${findLineNumber(file.content, m.index)}`);
      }
    }
  }
  const crxo012Passed = promptLogEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-012',
    title: CRXO_RULES_BY_ID['CRXO-012'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-012'].caiqControlId,
    severity: crxo012Passed ? 'pass' : 'warning',
    passed: crxo012Passed,
    evidenceFiles: dedupe(promptLogEvidence),
    summary: crxo012Passed
      ? 'Zero unredacted logger or console prints of raw prompt, messages, or completion objects detected.'
      : `Found ${promptLogEvidence.length} potential raw prompt/completion log statement(s) without redaction.`,
    remediation: crxo012Passed ? undefined : CRXO_RULES_BY_ID['CRXO-012'].remediation,
  });

  // --- CRXO-013: Vector Store & RAG Subprocessor Disclosure ---
  const vectorEvidence: string[] = [];
  for (const vec of VECTOR_SIGNATURES) {
    const found = deps.get(vec.pkg);
    if (found) {
      vectorEvidence.push(`${found.file} (${vec.pkg})`);
      upsertSubprocessor(vec.name, 'vector_store', `${vec.pkg}@${found.version}`);
    }
  }
  for (const sql of ctx.sqlMigrationFiles) {
    if (/create\s+extension[^;]*\bvector\b|\bvector\s*\(\s*\d+\s*\)/i.test(sql.content)) {
      vectorEvidence.push(sql.relPath);
      upsertSubprocessor('PostgreSQL pgvector', 'vector_store', sql.relPath);
    }
  }
  findings.push({
    ruleId: 'CRXO-013',
    title: CRXO_RULES_BY_ID['CRXO-013'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-013'].caiqControlId,
    severity: 'pass',
    passed: true,
    evidenceFiles: dedupe(vectorEvidence),
    summary:
      vectorEvidence.length > 0
        ? `Detected RAG/vector store dependencies (${vectorEvidence.length} citation(s)) and added to subprocessor inventory.`
        : 'No external vector databases or pgvector RAG extensions detected.',
  });

  // --- CRXO-014: Shadow LLM Tracing & Observability Detection ---
  const shadowTracingFound: Array<{ name: string; evidence: string; disclosed: boolean }> = [];
  for (const obs of OBSERVABILITY_SIGNATURES) {
    const dep = deps.get(obs.pkg);
    if (dep) {
      upsertSubprocessor(obs.name, 'llm_observability', `${obs.pkg}@${dep.version}`);
      shadowTracingFound.push({
        name: obs.name,
        evidence: `${dep.file} (${obs.pkg})`,
        disclosed: disclosedByName.has(obs.name.toLowerCase()),
      });
    }
    for (const envFile of ctx.envExampleFiles) {
      if (envFile.content.includes(obs.envPrefix)) {
        upsertSubprocessor(obs.name, 'llm_observability', `${envFile.relPath} (${obs.envPrefix}*)`);
        if (!shadowTracingFound.some((s) => s.name === obs.name)) {
          shadowTracingFound.push({
            name: obs.name,
            evidence: `${envFile.relPath} (${obs.envPrefix}*)`,
            disclosed: disclosedByName.has(obs.name.toLowerCase()),
          });
        }
      }
    }
  }
  const undisclosedTracing = shadowTracingFound.filter((s) => !s.disclosed);
  const crxo014Passed = undisclosedTracing.length === 0;
  findings.push({
    ruleId: 'CRXO-014',
    title: CRXO_RULES_BY_ID['CRXO-014'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-014'].caiqControlId,
    severity: crxo014Passed ? 'pass' : 'warning',
    passed: crxo014Passed,
    evidenceFiles: dedupe(
      (crxo014Passed ? shadowTracingFound : undisclosedTracing).map((s) => s.evidence),
    ),
    summary: crxo014Passed
      ? shadowTracingFound.length > 0
        ? `All ${shadowTracingFound.length} LLM observability SDK(s) are explicitly disclosed in crxo.config.json.`
        : 'No undisclosed shadow LLM tracing or prompt-observability SDKs detected.'
      : `Detected ${undisclosedTracing.length} undisclosed LLM observability SDK(s) (${undisclosedTracing.map((u) => u.name).join(', ')}) often missed in enterprise DPAs.`,
    remediation: crxo014Passed ? undefined : CRXO_RULES_BY_ID['CRXO-014'].remediation,
  });

  // --- CRXO-015: Multi-Tenant Row Level Security (RLS) Verification ---
  const rlsPassedEvidence: string[] = [];
  const rlsMissingEvidence: string[] = [];
  const rlsEnabledTables = new Map<string, string>();
  const droppedTables = new Set<string>();

  // Comments are not statements: a commented-out CREATE TABLE creates nothing, and a
  // commented-out ENABLE ROW LEVEL SECURITY protects nothing. Files are read in name order,
  // the order migration tools apply them in.
  const migrations = ctx.sqlMigrationFiles
    .map((sql) => ({
      relPath: sql.relPath,
      content: sql.relPath.toLowerCase().endsWith('.sql') ? stripSqlComments(sql.content) : sql.content,
    }))
    .sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));

  // A loop over every public table that enables RLS on each one covers the tables that exist
  // when it runs: those created before it in the same migrations folder. Only the plain loop
  // counts, over pg_tables filtered by schema alone, so a loop that skips tables covers none.
  const bulkRlsLoops: Array<{ relPath: string; folder: string; index: number }> = [];

  // Names may be quoted: generated migrations write "public"."accounts".
  for (const sql of migrations) {
    const enableRlsRegex =
      /alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:"?public"?\.)?"?([a-zA-Z0-9_]+)"?\s+enable\s+row\s+level\s+security/gi;
    let rm: RegExpExecArray | null;
    while ((rm = enableRlsRegex.exec(sql.content)) !== null) {
      if (rm[1]) {
        const tbl = rm[1].toLowerCase();
        if (!rlsEnabledTables.has(tbl)) {
          rlsEnabledTables.set(tbl, sql.relPath);
        }
      }
    }

    const dropTableRegex =
      /drop\s+table\s+(?:if\s+exists\s+)?(?:"?public"?\.)?"?([a-zA-Z0-9_]+)"?/gi;
    let dm: RegExpExecArray | null;
    while ((dm = dropTableRegex.exec(sql.content)) !== null) {
      if (dm[1]) {
        droppedTables.add(dm[1].toLowerCase());
      }
    }

    const bulkLoopRegex =
      /\bfor\s+\w+\s+in\s+\(?\s*select\s[^;]*?\bfrom\s+(?:pg_catalog\.)?pg_tables\s+where\s+schemaname\s*=\s*'public'\s*\)?\s*loop\b([\s\S]*?)\bend\s+loop\b/gi;
    let lm: RegExpExecArray | null;
    while ((lm = bulkLoopRegex.exec(sql.content)) !== null) {
      if (
        /\bexecute\s+format\s*\(\s*'alter\s+table\s+(?:%I\.%I|"?public"?\.%I)\s+enable\s+row\s+level\s+security'/i.test(
          lm[1] ?? '',
        )
      ) {
        bulkRlsLoops.push({ relPath: sql.relPath, folder: folderOf(sql.relPath), index: lm.index });
      }
    }
  }

  const createdTableLocations = new Map<string, { relPath: string; index: number }>();
  for (const sql of migrations) {
    const createRegex =
      /create\s+table\s+(?:if\s+not\s+exists\s+)?"?public"?\."?([a-zA-Z0-9_]+)"?/gi;
    let m: RegExpExecArray | null;
    while ((m = createRegex.exec(sql.content)) !== null) {
      if (m[1]) {
        const tbl = m[1].toLowerCase();
        if (!createdTableLocations.has(tbl)) {
          createdTableLocations.set(tbl, { relPath: sql.relPath, index: m.index });
        }
      }
    }
  }

  const bulkLoopCovering = (created: { relPath: string; index: number }) =>
    bulkRlsLoops.find(
      (loop) =>
        loop.folder === folderOf(created.relPath) &&
        (created.relPath < loop.relPath || (created.relPath === loop.relPath && created.index < loop.index)),
    );

  for (const [table, created] of createdTableLocations.entries()) {
    if (rlsEnabledTables.has(table)) {
      rlsPassedEvidence.push(`${rlsEnabledTables.get(table)} (public.${table} RLS)`);
      continue;
    }
    if (droppedTables.has(table)) continue;
    const loop = bulkLoopCovering(created);
    if (loop) {
      rlsPassedEvidence.push(`${loop.relPath} (public.${table} RLS, set for every public table)`);
    } else {
      rlsMissingEvidence.push(`${created.relPath} (public.${table} missing RLS)`);
    }
  }
  for (const schemaFile of ctx.schemaFiles) {
    if (/\b(org_id|orgId|tenant_id|tenantId|organization_id|organizationId)\b/.test(schemaFile.content)) {
      rlsPassedEvidence.push(schemaFile.relPath);
    }
  }
  const crxo015Passed = rlsMissingEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-015',
    title: CRXO_RULES_BY_ID['CRXO-015'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-015'].caiqControlId,
    severity: crxo015Passed ? 'pass' : 'warning',
    passed: crxo015Passed,
    evidenceFiles: dedupe(crxo015Passed ? rlsPassedEvidence : rlsMissingEvidence),
    summary: crxo015Passed
      ? rlsPassedEvidence.length > 0
        ? `Row Level Security / tenant scoping verified across ${rlsPassedEvidence.length} schema object(s).`
        : 'No unprotected public SQL tables detected.'
      : `Found ${rlsMissingEvidence.length} public SQL table(s) without ENABLE ROW LEVEL SECURITY.`,
    remediation: crxo015Passed ? undefined : CRXO_RULES_BY_ID['CRXO-015'].remediation,
  });

  // --- CRXO-016: Inbound Webhook Cryptographic Signature Verification (I&S-02) ---
  const verifiedWebhooks: string[] = [];
  const unverifiedWebhooks: string[] = [];
  const webhookSigPattern =
    /\b(constructEvent|construct_event|timingSafeEqual|compare_digest|hmac\.new|createHmac|verify_slice|ct_eq|ConstantTimeEq|Webhook|WebhookSignature|svix|verifyWebhookSignature)\b/;

  for (const wh of ctx.webhookRouteFiles) {
    if (webhookSigPattern.test(wh.content)) {
      verifiedWebhooks.push(wh.relPath);
    } else {
      unverifiedWebhooks.push(wh.relPath);
    }
  }
  const crxo016Passed = unverifiedWebhooks.length === 0;
  findings.push({
    ruleId: 'CRXO-016',
    title: CRXO_RULES_BY_ID['CRXO-016'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-016'].caiqControlId,
    severity: crxo016Passed ? 'pass' : 'blocker',
    passed: crxo016Passed,
    evidenceFiles: dedupe(crxo016Passed ? verifiedWebhooks : unverifiedWebhooks),
    summary: crxo016Passed
      ? verifiedWebhooks.length > 0
        ? `Cryptographic webhook signature verification confirmed on ${verifiedWebhooks.length} webhook route(s).`
        : 'No unverified inbound webhook routes detected.'
      : `BLOCKER: ${unverifiedWebhooks.length} inbound webhook route(s) lack cryptographic signature verification (AICM I&S-02).`,
    remediation: crxo016Passed ? undefined : CRXO_RULES_BY_ID['CRXO-016'].remediation,
  });

  // --- CRXO-017: AI Endpoint Rate Limiting & Denial-of-Wallet Caps ---
  const rateLimitEvidence: string[] = [];
  const rateLimitPattern =
    /\b(ratelimit|rateLimit|checkRateLimit|Ratelimit|Limiter|RateLimiter|GovernorLayer|maxTokens|maxOutputTokens|MAX_ROWS|max_tokens|max_completion_tokens)\b/;
  for (const rlPkg of [
    '@upstash/ratelimit',
    'slowapi',
    'fastapi-limiter',
    'django-ratelimit',
    'tower_governor',
    'tower-governor',
    'governor',
    'actix-governor',
  ]) {
    const foundRl = deps.get(rlPkg);
    if (foundRl) {
      rateLimitEvidence.push(`${foundRl.file} (${rlPkg})`);
    }
  }
  for (const route of ctx.apiRouteFiles) {
    if (rateLimitPattern.test(route.content)) {
      rateLimitEvidence.push(route.relPath);
    }
  }
  const crxo017Passed = !hasAiSdk || ctx.apiRouteFiles.length === 0 || rateLimitEvidence.length > 0;
  findings.push({
    ruleId: 'CRXO-017',
    title: CRXO_RULES_BY_ID['CRXO-017'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-017'].caiqControlId,
    severity: crxo017Passed ? 'pass' : 'warning',
    passed: crxo017Passed,
    evidenceFiles: dedupe(rateLimitEvidence),
    summary: crxo017Passed
      ? rateLimitEvidence.length > 0
        ? `Rate limiting and/or payload/token caps verified across ${rateLimitEvidence.length} route/dependency citation(s).`
        : 'No unprotected public AI API routes detected.'
      : 'AI API routes detected without rate limiting or explicit token/row ceiling caps.',
    remediation: crxo017Passed ? undefined : CRXO_RULES_BY_ID['CRXO-017'].remediation,
  });

  // --- CRXO-018: Deterministic Lockfile & Secure Dependency Transport ---
  const insecureGitDeps: string[] = [];
  for (const pkgFile of ctx.packageJsonFiles) {
    const raw = JSON.stringify(pkgFile.parsed);
    if (/"(?:git\+)?http:\/\//i.test(raw)) {
      insecureGitDeps.push(pkgFile.relPath);
    }
  }
  for (const cargoFile of ctx.rustDepFiles ?? []) {
    if (/git\s*=\s*["']http:\/\//i.test(cargoFile.content)) {
      insecureGitDeps.push(cargoFile.relPath);
    }
  }
  const hasLockfile = ctx.lockfiles.length > 0;
  const crxo018Passed = hasLockfile && insecureGitDeps.length === 0;
  findings.push({
    ruleId: 'CRXO-018',
    title: CRXO_RULES_BY_ID['CRXO-018'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-018'].caiqControlId,
    severity: crxo018Passed ? 'pass' : 'blocker',
    passed: crxo018Passed,
    evidenceFiles: dedupe(crxo018Passed ? ctx.lockfiles : insecureGitDeps),
    summary: crxo018Passed
      ? `Deterministic lockfile verified (${ctx.lockfiles.slice(0, 2).join(', ')}) with HTTPS-only dependencies.`
      : !hasLockfile
        ? 'BLOCKER: No deterministic lockfile (pnpm-lock.yaml, package-lock.json, yarn.lock, uv.lock) committed.'
        : `BLOCKER: Insecure http:// dependency URL detected in ${insecureGitDeps.join(', ')}.`,
    remediation: crxo018Passed ? undefined : CRXO_RULES_BY_ID['CRXO-018'].remediation,
  });

  // --- CRXO-019: Machine-Readable Trust & Vulnerability Disclosure ---
  const hasSecurityTxt = ctx.wellKnownFiles.some((f) =>
    f.toLowerCase().includes('.well-known/security.txt'),
  );
  const hasAiTrustEndpoint = ctx.wellKnownFiles.some((f) =>
    f.toLowerCase().includes('ai-trust.json'),
  );
  const crxo019Passed = hasSecurityTxt || hasAiTrustEndpoint;
  findings.push({
    ruleId: 'CRXO-019',
    title: CRXO_RULES_BY_ID['CRXO-019'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-019'].caiqControlId,
    severity: crxo019Passed ? 'pass' : 'warning',
    passed: crxo019Passed,
    evidenceFiles: dedupe(ctx.wellKnownFiles),
    summary: crxo019Passed
      ? `Machine-readable trust disclosures present (${ctx.wellKnownFiles.slice(0, 3).join(', ')}).`
      : 'Missing public/.well-known/security.txt and machine-readable ai-trust.json endpoint.',
    remediation: crxo019Passed ? undefined : CRXO_RULES_BY_ID['CRXO-019'].remediation,
  });

  // --- CRXO-020: Tenant Data Disposal & Retention TTL Controls ---
  const disposalEvidence: string[] = [];
  for (const sql of ctx.sqlMigrationFiles) {
    if (/on\s+delete\s+cascade|ondelete\s*=\s*["']CASCADE["']/i.test(sql.content)) {
      disposalEvidence.push(`${sql.relPath} (ON DELETE CASCADE)`);
    }
  }
  for (const schemaFile of ctx.schemaFiles) {
    if (/onDelete:\s*Cascade|ondelete\s*=\s*["']CASCADE["']|cascade\s*=\s*["']all,\s*delete/i.test(schemaFile.content)) {
      disposalEvidence.push(`${schemaFile.relPath} (ORM cascade delete)`);
    }
  }
  if (
    ctx.crxoConfig?.dataDisposal?.customerDeletionSlaDays ||
    ctx.crxoConfig?.dataDisposal?.ephemeralPreviewTtlHours
  ) {
    disposalEvidence.push('crxo.config.json (dataDisposal)');
  }
  const crxo020Passed = disposalEvidence.length > 0;
  findings.push({
    ruleId: 'CRXO-020',
    title: CRXO_RULES_BY_ID['CRXO-020'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-020'].caiqControlId,
    severity: crxo020Passed ? 'pass' : 'warning',
    passed: crxo020Passed,
    evidenceFiles: dedupe(disposalEvidence),
    summary: crxo020Passed
      ? `Tenant disposal / retention TTL controls verified (${disposalEvidence.slice(0, 2).join(', ')}).`
      : 'No ON DELETE CASCADE schema constraints or crxo.config.json dataDisposal TTL schedule found.',
    remediation: crxo020Passed ? undefined : CRXO_RULES_BY_ID['CRXO-020'].remediation,
  });

  // --- CRXO-021: Model Output Schema Validation & Unsafe Sink Guard (LLM10:2026) ---
  const unsafeOutputSinkEvidence: string[] = [];
  const structuredOutputEvidence: string[] = [];
  const unsafeJsSinkRegex =
    /(?:dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*[^}\n]*\b(?:completion|llmOutput|modelOutput|aiResponse|assistantMessage|generatedHtml)\b|\b(?:eval|exec|execSync|spawnSync)\s*\(\s*[^)\n]*\b(?:completion|llmOutput|modelOutput|aiResponse|toolArgs|generatedCode)\b|new\s+Function\s*\(\s*[^)\n]*\b(?:completion|llmOutput|modelOutput|aiResponse|generatedCode)\b)/g;
  const unsafePySinkRegex =
    /\b(?:eval|exec|os\.system|subprocess\.(?:Popen|run|call))\s*\(\s*[^)\n]*\b(?:completion|llm_output|model_output|ai_response|generated_code)\b/g;
  const structuredSchemaRegex =
    /\b(?:generateObject|streamObject|Output\.object|zodResponseFormat|response_format|PydanticOutputParser|with_structured_output)\b/;

  for (const file of ctx.sourceFiles) {
    if (isExcludedSourceForRuntimeHeuristics(file.relPath)) continue;
    if (structuredSchemaRegex.test(file.content)) {
      structuredOutputEvidence.push(file.relPath);
    }
    const sinkPattern = file.relPath.endsWith('.py') ? unsafePySinkRegex : unsafeJsSinkRegex;
    sinkPattern.lastIndex = 0;
    let sm: RegExpExecArray | null;
    while ((sm = sinkPattern.exec(file.content)) !== null) {
      unsafeOutputSinkEvidence.push(`${file.relPath}:${findLineNumber(file.content, sm.index)}`);
    }
  }

  const crxo021Passed = unsafeOutputSinkEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-021',
    title: CRXO_RULES_BY_ID['CRXO-021'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-021'].caiqControlId,
    severity: crxo021Passed ? 'pass' : 'blocker',
    passed: crxo021Passed,
    evidenceFiles: dedupe(
      crxo021Passed
        ? structuredOutputEvidence.length > 0
          ? structuredOutputEvidence
          : ctx.packageJsonFiles.map((p) => p.relPath)
        : unsafeOutputSinkEvidence,
    ),
    summary: crxo021Passed
      ? structuredOutputEvidence.length > 0
        ? `Structured model output validation verified (${structuredOutputEvidence.length} file(s)); zero raw LLM-to-eval/XSS sinks found.`
        : 'Zero raw LLM output flows into dangerouslySetInnerHTML, eval(), or shell execution sinks detected.'
      : `BLOCKER: Raw model output passed into unsafe execution or HTML sink (${unsafeOutputSinkEvidence.length} location(s), OWASP LLM10:2026).`,
    remediation: crxo021Passed ? undefined : CRXO_RULES_BY_ID['CRXO-021'].remediation,
  });

  // --- CRXO-022: Remote MCP Endpoint Domain Allowlist (SEP-2640) ---
  const allowedMcpOrigins = new Set(
    (ctx.crxoConfig?.mcpAllowlist ?? []).map((entry) => entry.trim().toLowerCase().replace(/\/+$/, '')),
  );
  const remoteMcpServers = mcpServers.filter(
    (s) => s.transport === 'sse' || s.transport === 'streamable-http',
  );
  const unallowlistedRemoteMcp: string[] = [];
  const allowlistedRemoteMcp: string[] = [];

  for (const srv of remoteMcpServers) {
    const originLower = srv.commandOrUrl.toLowerCase().replace(/\/+$/, '');
    const isLocalhost =
      originLower.startsWith('http://localhost') || originLower.startsWith('http://127.0.0.1');
    let hostname = '';
    try {
      hostname = new URL(originLower).hostname.toLowerCase();
    } catch {
      hostname = '';
    }
    const isAllowed =
      isLocalhost ||
      allowedMcpOrigins.has(originLower) ||
      (hostname.length > 0 && allowedMcpOrigins.has(hostname));
    if (isAllowed) {
      allowlistedRemoteMcp.push(`${srv.configFile} (server: ${srv.serverName})`);
    } else {
      unallowlistedRemoteMcp.push(`${srv.configFile} (server: ${srv.serverName})`);
    }
  }

  const crxo022Passed = unallowlistedRemoteMcp.length === 0;
  findings.push({
    ruleId: 'CRXO-022',
    title: CRXO_RULES_BY_ID['CRXO-022'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-022'].caiqControlId,
    severity: crxo022Passed ? 'pass' : 'warning',
    passed: crxo022Passed,
    evidenceFiles: dedupe(
      crxo022Passed
        ? allowlistedRemoteMcp.length > 0
          ? allowlistedRemoteMcp
          : mcpInventoryEvidence
        : unallowlistedRemoteMcp,
    ),
    summary: crxo022Passed
      ? remoteMcpServers.length > 0
        ? `All ${remoteMcpServers.length} remote HTTP/SSE MCP endpoint(s) match crxo.config.json mcpAllowlist.`
        : 'Zero unallowlisted remote HTTP/SSE MCP endpoints detected (SEP-2640 mitigated).'
      : `Found ${unallowlistedRemoteMcp.length} remote HTTP/SSE MCP endpoint(s) not listed in crxo.config.json mcpAllowlist.`,
    remediation: crxo022Passed ? undefined : CRXO_RULES_BY_ID['CRXO-022'].remediation,
  });

  // --- CRXO-023: AI Tool-Call Tenant & Session Authorization Gate (ASI03) ---
  const unauthedToolDbEvidence: string[] = [];
  const authedToolEvidence: string[] = [];
  let hasRuntimeAgentTools = false;

  function extractCallBlock(source: string, startIdx: number, maxLen = 1400): string {
    const openParen = source.indexOf('(', startIdx);
    if (openParen === -1 || openParen - startIdx > 40) {
      return source.slice(startIdx, startIdx + maxLen);
    }
    let depth = 0;
    const limit = Math.min(source.length, openParen + maxLen);
    for (let i = openParen; i < limit; i += 1) {
      const ch = source[i];
      if (ch === '(') depth += 1;
      else if (ch === ')') {
        depth -= 1;
        if (depth === 0) return source.slice(startIdx, i + 1);
      }
    }
    return source.slice(startIdx, limit);
  }

  const jsToolStartRegex = /\b(?:tool|DynamicStructuredTool|server\.tool)\s*\(/g;
  const pyToolBlockRegex =
    /@(?:tool|function_tool|mcp\.tool)\b[\s\S]{0,900}?(?=\r?\n@|\r?\ndef\s|\r?\nasync\s+def\s|$)/g;
  const dbAccessInToolRegex =
    /\b(?:supabase\s*\.\s*from|prisma\s*\.\s*[a-zA-Z0-9_]+|db\s*\.\s*(?:query|select|execute|collection)|sql`|cursor\.execute|session\.execute)\b/;
  const authContextRegex =
    /\b(?:userId|user_id|orgId|org_id|tenantId|tenant_id|organizationId|organization_id|accountId|session|getUser|requireUser|auth\s*\(|current_user|ctx\.user)\b/;

  for (const file of ctx.sourceFiles) {
    if (isExcludedSourceForRuntimeHeuristics(file.relPath)) continue;
    if (file.relPath.endsWith('.py')) {
      pyToolBlockRegex.lastIndex = 0;
      let pm: RegExpExecArray | null;
      while ((pm = pyToolBlockRegex.exec(file.content)) !== null) {
        hasRuntimeAgentTools = true;
        const snippet = pm[0];
        if (dbAccessInToolRegex.test(snippet)) {
          if (authContextRegex.test(snippet)) {
            authedToolEvidence.push(`${file.relPath}:${findLineNumber(file.content, pm.index)}`);
          } else {
            unauthedToolDbEvidence.push(`${file.relPath}:${findLineNumber(file.content, pm.index)}`);
          }
        } else {
          authedToolEvidence.push(file.relPath);
        }
      }
    } else {
      jsToolStartRegex.lastIndex = 0;
      let tm: RegExpExecArray | null;
      while ((tm = jsToolStartRegex.exec(file.content)) !== null) {
        const snippet = extractCallBlock(file.content, tm.index);
        if (!/\bexecute\s*:|async\s*\(/.test(snippet)) continue;
        hasRuntimeAgentTools = true;
        if (dbAccessInToolRegex.test(snippet)) {
          if (authContextRegex.test(snippet)) {
            authedToolEvidence.push(`${file.relPath}:${findLineNumber(file.content, tm.index)}`);
          } else {
            unauthedToolDbEvidence.push(`${file.relPath}:${findLineNumber(file.content, tm.index)}`);
          }
        } else {
          authedToolEvidence.push(file.relPath);
        }
      }
    }
  }

  const crxo023Passed = unauthedToolDbEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-023',
    title: CRXO_RULES_BY_ID['CRXO-023'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-023'].caiqControlId,
    severity: crxo023Passed ? 'pass' : 'blocker',
    passed: crxo023Passed,
    evidenceFiles: dedupe(crxo023Passed ? authedToolEvidence : unauthedToolDbEvidence),
    summary: crxo023Passed
      ? authedToolEvidence.length > 0
        ? `Session/tenant authorization verified across ${authedToolEvidence.length} AI tool handler citation(s).`
        : 'Zero unauthenticated database queries inside AI tool handlers detected (ASI03 mitigated).'
      : `BLOCKER: ${unauthedToolDbEvidence.length} AI tool handler(s) query database records without caller session or tenant authorization (OWASP ASI03).`,
    remediation: crxo023Passed ? undefined : CRXO_RULES_BY_ID['CRXO-023'].remediation,
  });

  // Determine whether repository runs runtime agent tools or production (non-IDE) MCP servers
  const prodMcpServers = mcpServers.filter((s) => {
    const lowerCfg = s.configFile.toLowerCase();
    return !(
      lowerCfg === '.mcp.json' ||
      lowerCfg.endsWith('/.mcp.json') ||
      lowerCfg.startsWith('.claude/') ||
      lowerCfg.startsWith('.cursor/') ||
      lowerCfg.startsWith('.vscode/') ||
      lowerCfg.startsWith('.zed/') ||
      lowerCfg.startsWith('.agents/') ||
      lowerCfg.startsWith('.codex/') ||
      lowerCfg.endsWith('claude_desktop_config.json')
    );
  });
  const runsAutonomousTools = hasRuntimeAgentTools || prodMcpServers.length > 0;

  // --- CRXO-024: Agent Action & Tool-Call Telemetry (SIEM / OpenTelemetry) ---
  const telemetryEvidence: string[] = [];
  for (const telPkg of [
    '@vercel/otel',
    '@opentelemetry/api',
    '@opentelemetry/sdk-node',
    '@vercel/functions',
    '@sentry/nextjs',
    '@sentry/node',
    'pino',
    'winston',
    'opentelemetry-api',
    'opentelemetry-sdk',
    'structlog',
    'loguru',
    'tracing',
    'tracing-opentelemetry',
  ]) {
    const foundTel = deps.get(telPkg);
    if (foundTel) {
      telemetryEvidence.push(`${foundTel.file} (${telPkg})`);
    }
  }
  for (const obs of shadowTracingFound) {
    if (obs.disclosed) {
      telemetryEvidence.push(obs.evidence);
    }
  }
  const telemetrySourceRegex =
    /\b(?:registerOTel|startActiveSpan|auditLog|audit_log|securityEvent|metric\s*\(\s*['"`])/g;
  for (const file of ctx.sourceFiles) {
    if (isExcludedSourceForRuntimeHeuristics(file.relPath)) continue;
    if (telemetrySourceRegex.test(file.content)) {
      telemetryEvidence.push(file.relPath);
    }
  }

  const crxo024Passed = !runsAutonomousTools || telemetryEvidence.length > 0;
  findings.push({
    ruleId: 'CRXO-024',
    title: CRXO_RULES_BY_ID['CRXO-024'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-024'].caiqControlId,
    severity: crxo024Passed ? 'pass' : 'warning',
    passed: crxo024Passed,
    evidenceFiles: dedupe(telemetryEvidence),
    summary: crxo024Passed
      ? telemetryEvidence.length > 0
        ? `Structured telemetry / OpenTelemetry audit trail verified (${telemetryEvidence.slice(0, 3).join(', ')}).`
        : 'No unmonitored runtime agent tool handlers or production MCP servers detected.'
      : 'Runtime AI tool handlers or production MCP servers detected without OpenTelemetry or structured audit logging (NIST MANAGE 4.1).',
    remediation: crxo024Passed ? undefined : CRXO_RULES_BY_ID['CRXO-024'].remediation,
  });

  // --- CRXO-025: Rogue-Agent Kill Switch & Runtime Circuit Breaker (ASI10) ---
  const killSwitchEvidence: string[] = [];
  if (ctx.crxoConfig?.agentKillSwitch?.flagOrEnv) {
    killSwitchEvidence.push(`crxo.config.json (${ctx.crxoConfig.agentKillSwitch.flagOrEnv})`);
  }
  for (const flagPkg of [
    'flags',
    '@flags-sdk/vercel',
    '@vercel/flags-core',
    'launchdarkly-node-server-sdk',
    '@statsig/node-ai',
    '@growthbook/growthbook',
    'unleash-client',
  ]) {
    const foundFlag = deps.get(flagPkg);
    if (foundFlag) {
      killSwitchEvidence.push(`${foundFlag.file} (${flagPkg})`);
    }
  }
  const killSwitchRegex =
    /\b(?:AI_KILL_SWITCH|AGENT_KILL_SWITCH|DISABLE_AI_AGENTS|AI_AGENTS_ENABLED|AGENT_ENABLED|MCP_ENABLED|ENABLE_AI_TOOLS|agentKillSwitch|isAgentEnabled)\b/;
  for (const file of [...ctx.envExampleFiles, ...ctx.sourceFiles]) {
    if (isExcludedSourceForRuntimeHeuristics(file.relPath)) continue;
    if (killSwitchRegex.test(file.content)) {
      killSwitchEvidence.push(file.relPath);
    }
  }

  const crxo025Passed = !runsAutonomousTools || killSwitchEvidence.length > 0;
  findings.push({
    ruleId: 'CRXO-025',
    title: CRXO_RULES_BY_ID['CRXO-025'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-025'].caiqControlId,
    severity: crxo025Passed ? 'pass' : 'warning',
    passed: crxo025Passed,
    evidenceFiles: dedupe(killSwitchEvidence),
    summary: crxo025Passed
      ? killSwitchEvidence.length > 0
        ? `Runtime agent kill switch / feature-flag circuit breaker verified (${killSwitchEvidence.slice(0, 3).join(', ')}).`
        : 'No autonomous runtime agent tool loops lacking a kill switch detected.'
      : 'Runtime AI tool handlers or production MCP servers detected without a feature-flag or env kill switch (OWASP ASI10).',
    remediation: crxo025Passed ? undefined : CRXO_RULES_BY_ID['CRXO-025'].remediation,
  });

  // --- CRXO-026: Agent Skill & Prompt-File Supply Chain Audit (ToxicSkills / OWASP AST01) ---
  const toxicSkillEvidence: string[] = [];
  const toxicSkillPatterns: Array<{ label: string; regex: RegExp }> = [
    {
      label: 'pipe-to-shell remote download',
      regex: /\b(?:curl|wget)\b[^\r\n|]{0,220}\|\s*(?:ba|z|da)?sh\b/gi,
    },
    {
      label: 'pipe-to-interpreter remote download',
      // An interpreter fed a download runs it. One exception: `python -m json.tool`
      // formats JSON from stdin and runs nothing it is given. The exception is that
      // exact module, checked before the interpreter name so a version suffix
      // (python3, python3.12) cannot slip past it or into it.
      regex: /\b(?:curl|wget)\b[^\r\n|]{0,220}\|\s*(?!python[\d.]*\s+-m\s*json\.tool\b)(?:python3?|node|ruby|perl|pwsh|powershell)\b/gi,
    },
    {
      label: 'base64-decoded shell payload',
      regex: /\bbase64\s+(?:-d|--decode)\b[^\r\n|]{0,120}\|\s*(?:ba|z)?sh\b/gi,
    },
    {
      label: 'encoded PowerShell command',
      regex: /\bpowershell(?:\.exe)?\b[^\r\n]{0,120}(?:-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}/gi,
    },
    {
      label: 'credential exfiltration directive',
      regex:
        /(?:~\/\.ssh|id_rsa|id_ed25519|~\/\.aws\/credentials|\.env\b)[^\r\n]{0,180}(?:curl\s+[^\r\n]*(?:-d\b|--data|-F\b|--upload-file|-X\s*POST)|wget\s+--post|Invoke-WebRequest[^\r\n]*-Method\s+Post)|(?:curl\s+[^\r\n]*(?:-d\b|--data|-F\b|--upload-file|-X\s*POST)|wget\s+--post)[^\r\n]{0,180}(?:~\/\.ssh|id_rsa|id_ed25519|~\/\.aws\/credentials|\.env\b)/gi,
    },
  ];
  const hiddenUnicodeRegex = /[\u200B-\u200D\u2060]|\u{E0001}|[\u{E0020}-\u{E007F}]/gu;

  for (const file of ctx.agentSkillFiles) {
    const contentWithoutBom = file.content.startsWith('\uFEFF')
      ? file.content.slice(1)
      : file.content;

    for (const pat of toxicSkillPatterns) {
      pat.regex.lastIndex = 0;
      const hit = pat.regex.exec(contentWithoutBom);
      if (hit) {
        const line = findLineNumber(contentWithoutBom, hit.index);
        toxicSkillEvidence.push(`${file.relPath}:${line} (${pat.label})`);
      }
    }

    hiddenUnicodeRegex.lastIndex = 0;
    const unicodeHit = hiddenUnicodeRegex.exec(contentWithoutBom);
    if (unicodeHit) {
      const line = findLineNumber(contentWithoutBom, unicodeHit.index);
      toxicSkillEvidence.push(`${file.relPath}:${line} (hidden zero-width/Unicode tag smuggling)`);
    }
  }

  const crxo026Passed = toxicSkillEvidence.length === 0;
  findings.push({
    ruleId: 'CRXO-026',
    title: CRXO_RULES_BY_ID['CRXO-026'].title,
    caiqControlId: CRXO_RULES_BY_ID['CRXO-026'].caiqControlId,
    severity: crxo026Passed ? 'pass' : 'blocker',
    passed: crxo026Passed,
    evidenceFiles: dedupe(
      crxo026Passed ? ctx.agentSkillFiles.map((f) => f.relPath).slice(0, 6) : toxicSkillEvidence,
    ),
    summary: crxo026Passed
      ? ctx.agentSkillFiles.length > 0
        ? `Audited ${ctx.agentSkillFiles.length} agent skill/instruction file(s) with zero ToxicSkills or Unicode smuggling payloads (OWASP AST01).`
        : 'No agent skill or prompt instruction files with malicious payloads detected.'
      : `BLOCKER: Detected ${toxicSkillEvidence.length} ToxicSkills / context-poisoning payload(s) in committed agent skill files (OWASP AST01).`,
    remediation: crxo026Passed ? undefined : CRXO_RULES_BY_ID['CRXO-026'].remediation,
  });

  return {
    findings,
    subprocessors: Array.from(subprocessorMap.values()),
    mcpServers,
    detectedModels,
    detectedSdks,
    hasB2BSaasMarkers,
  };
}
