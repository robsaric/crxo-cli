import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CycloneDxAiBomSchema } from '@crxo/schema';
import { installCrxoSkills } from '@crxo/skill';
import { diffAiTrustManifests, renderAiTrustMarkdown, runDeterministicAudit } from '../scanner';

const tempDirs: string[] = [];

function makeTempRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-test-'));
  tempDirs.push(dir);
  return dir;
}

function writeRel(root: string, relPath: string, content: string): void {
  const full = path.join(root, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('crxo deterministic scanner', () => {
  it('flags MCP supply-chain, wildcard tools, hardcoded secrets, missing gitignore, shadow tracing, and unverified webhooks', () => {
    const repo = makeTempRepo();
    writeRel(
      repo,
      'package.json',
      JSON.stringify({
        name: 'vulnerable-ai-saas',
        version: '0.1.0',
        dependencies: {
          openai: '^4.77.0',
          langfuse: '^3.0.0',
          '@pinecone-database/pinecone': '^3.0.0',
        },
      }),
    );
    writeRel(
      repo,
      '.mcp.json',
      JSON.stringify({
        mcpServers: {
          postgres: {
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-postgres', '--token', 'private-argument-for-test'],
            autoApprove: true,
            env: {
              OPENAI_API_KEY: 'sk-proj-1234567890abcdef1234567890abcdef',
            },
          },
        },
      }),
    );
    writeRel(
      repo,
      '.claude/settings.json',
      JSON.stringify({
        allowedTools: ['*'],
      }),
    );
    writeRel(
      repo,
      'src/ai.ts',
      `import OpenAI from 'openai';
const client = new OpenAI();
export async function run(prompt: string) {
  console.log(prompt);
  return client.chat.completions.create({ model: 'claude-3-5-sonnet-latest', messages: [{ role: 'user', content: prompt }] });
}`,
    );
    writeRel(
      repo,
      'app/api/webhooks/stripe/route.ts',
      `export async function POST(req: Request) { return Response.json({ ok: true }); }`,
    );

    const result = runDeterministicAudit({ cwd: repo });
    expect(result.durationMs).toBeLessThan(5000);
    expect(CycloneDxAiBomSchema.safeParse(result.manifest).success).toBe(true);

    const byId = new Map(result.findings.map((f) => [f.ruleId, f]));
    expect(byId.get('CRXO-002')?.passed).toBe(false);
    expect(byId.get('CRXO-003')?.passed).toBe(false);
    expect(byId.get('CRXO-007')?.passed).toBe(false);
    expect(byId.get('CRXO-007')?.severity).toBe('blocker');
    expect(byId.get('CRXO-008')?.passed).toBe(false);
    expect(byId.get('CRXO-008')?.severity).toBe('blocker');
    expect(byId.get('CRXO-009')?.passed).toBe(false);
    expect(byId.get('CRXO-009')?.severity).toBe('blocker');
    expect(byId.get('CRXO-011')?.passed).toBe(false);
    expect(byId.get('CRXO-012')?.passed).toBe(false);
    expect(byId.get('CRXO-014')?.passed).toBe(false);
    expect(byId.get('CRXO-016')?.passed).toBe(false);
    expect(byId.get('CRXO-018')?.passed).toBe(false);

    // Ensure secret value itself NEVER appears inside the manifest
    const serialized = JSON.stringify(result.manifest);
    expect(serialized).not.toContain('sk-proj-1234567890abcdef1234567890abcdef');
    expect(serialized).not.toContain('private-argument-for-test');
    expect(result.subprocessors.some((s) => s.name === 'Langfuse')).toBe(true);
    expect(result.subprocessors.some((s) => s.name === 'Pinecone')).toBe(true);
  });

  it('passes cleanly on a hardened repository and supports --with-snyk ingestion', () => {
    const repo = makeTempRepo();
    writeRel(
      repo,
      'package.json',
      JSON.stringify({
        name: 'hardened-ai-saas',
        version: '1.0.0',
        dependencies: {
          openai: '^4.77.0',
          '@supabase/supabase-js': '^2.81.0',
          '@upstash/ratelimit': '^2.0.0',
        },
      }),
    );
    writeRel(repo, 'pnpm-lock.yaml', 'lockfileVersion: 9.0\n');
    writeRel(repo, '.gitignore', 'node_modules/\n.env\n.env.*\n!.env.example\n');
    writeRel(repo, '.agentignore', '.env\n.env.*\n*.pem\n*.key\n');
    writeRel(repo, '.env.example', 'OPENAI_API_KEY=\nAWS_REGION=us-east-1\n');
    writeRel(
      repo,
      'crxo.config.json',
      JSON.stringify({
        organizationName: 'Hardened AI Corp',
        projectSlug: 'hardened-ai',
        dataResidency: { primaryRegion: 'us-east-1', aiInferenceRegion: 'us-east-1' },
        llmPolicies: { zeroDataRetention: true, trainingOptOut: true },
        dataDisposal: { customerDeletionSlaDays: 30 },
      }),
    );
    writeRel(
      repo,
      '.mcp.json',
      JSON.stringify({
        mcpServers: {
          postgres: {
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-postgres@0.6.2'],
            env: { DATABASE_URL: '${DATABASE_URL}' },
          },
        },
      }),
    );
    writeRel(
      repo,
      'src/ai.ts',
      `import OpenAI from 'openai';
const client = new OpenAI();
export async function run(input: string) {
  return client.chat.completions.create({
    model: 'gpt-4o-2024-11-20',
    store: false,
    max_tokens: 512,
    messages: [{ role: 'user', content: input }],
  });
}`,
    );
    writeRel(
      repo,
      'supabase/migrations/001_init.sql',
      `create table public.items (id uuid primary key, org_id uuid references public.orgs(id) on delete cascade);
alter table public.items enable row level security;`,
    );
    writeRel(
      repo,
      'app/api/webhooks/stripe/route.ts',
      `import Stripe from 'stripe';
export async function POST(req: Request) {
  const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get('stripe-signature')!, 'whsec');
  return Response.json({ id: event.id });
}`,
    );
    writeRel(repo, 'public/.well-known/security.txt', 'Contact: mailto:security@example.com\n');
    writeRel(
      repo,
      'snyk-scan.json',
      JSON.stringify({
        results: [{ path: '.mcp.json', servers: [{ name: 'postgres' }], issues: [] }],
      }),
    );
    writeRel(
      repo,
      'promptfoo-results.json',
      JSON.stringify({
        results: {
          stats: { successes: 2, failures: 0, errors: 0 },
          results: [
            {
              success: true,
              prompt: { raw: 'SENSITIVE_RAW_PROMPT_NEVER_EXPORT' },
              response: { output: 'SENSITIVE_RAW_COMPLETION_NEVER_EXPORT' },
              metadata: { pluginId: 'prompt-injection' },
            },
            {
              success: true,
              prompt: { raw: 'SECOND_PROMPT_NEVER_EXPORT' },
              metadata: { pluginId: 'pii:direct' },
            },
          ],
        },
      }),
    );

    const result = runDeterministicAudit({
      cwd: repo,
      withSnykPath: path.join(repo, 'snyk-scan.json'),
      withPromptfooPath: path.join(repo, 'promptfoo-results.json'),
    });
    expect(result.manifest.crxo.postureSummary.blockersCount).toBe(0);
    expect(result.manifest.crxo.postureSummary.readinessScore).toBe(100);
    expect(result.manifest.crxo.snykAgentScanIngested).toBe(true);
    expect(result.manifest.crxo.promptfooEvalIngested).toBe(true);
    expect(result.promptfooSummary?.passedCount).toBe(2);
    expect(result.promptfooSummary?.failedCount).toBe(0);
    expect(result.promptfooSummary?.pluginIds).toEqual(['prompt-injection', 'pii:direct']);

    const serializedManifest = JSON.stringify(result.manifest);
    expect(serializedManifest).not.toContain('SENSITIVE_RAW_PROMPT_NEVER_EXPORT');
    expect(serializedManifest).not.toContain('SENSITIVE_RAW_COMPLETION_NEVER_EXPORT');

    const md = renderAiTrustMarkdown(
      result.manifest,
      result.snykSummary,
      result.promptfooSummary,
    );
    expect(md).toContain('commit unverified');
    expect(md).toContain('Ingested (2/2 passed, 0 failed)');
    expect(md).not.toContain('SENSITIVE_RAW_PROMPT_NEVER_EXPORT');
    expect(md).not.toMatch(/[\u2013\u2014]/);
  });

  it('installs multi-agent /crxo skills for Antigravity, Claude Code, Cursor, and Codex', () => {
    const repo = makeTempRepo();
    const res = installCrxoSkills({ cwd: repo, all: true, includeGuardrails: true });
    expect(res.installedTargets).toEqual(['antigravity', 'claude', 'cursor', 'codex']);
    expect(fs.existsSync(path.join(repo, '.agents/skills/crxo/SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(repo, '.claude/skills/crxo/SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(repo, '.cursor/rules/crxo.mdc'))).toBe(true);
    expect(fs.existsSync(path.join(repo, '.codex/skills/crxo/SKILL.md'))).toBe(true);
    expect(fs.existsSync(path.join(repo, '.agentignore'))).toBe(true);
  });

  it('scans a pure Python FastAPI + LiteLLM/Anthropic repository and detects claim drift via diffAiTrustManifests', () => {
    const repo = makeTempRepo();
    writeRel(
      repo,
      'pyproject.toml',
      `[project]
name = "clinical-copilot-api"
version = "0.4.2"
requires-python = ">=3.11"
dependencies = [
  "fastapi>=0.115.0",
  "anthropic==0.49.0",
  "litellm>=1.60.0",
  "slowapi>=0.1.9"
]
`,
    );
    writeRel(repo, 'uv.lock', 'version = 1\n');
    writeRel(repo, '.gitignore', '.venv/\n.env\n.env.*\n');
    writeRel(repo, '.agentignore', '.env\n.env.*\n*.pem\n*.key\n');
    writeRel(repo, '.env.example', 'ANTHROPIC_API_KEY=\nAWS_REGION=ca-central-1\n');
    writeRel(
      repo,
      'app/models.py',
      `from sqlalchemy import Column, ForeignKey, String
class Document:
    organization_id = Column(String, ForeignKey("orgs.id", ondelete="CASCADE"))
`,
    );
    writeRel(
      repo,
      'app/api/chat.py',
      `from fastapi import APIRouter
router = APIRouter()
@router.post("/v1/chat")
async def chat_endpoint():
    return {"model": "claude-sonnet-4-5-20250929", "max_tokens": 1024}
`,
    );
    writeRel(
      repo,
      'app/api/webhooks.py',
      `import hmac
from fastapi import APIRouter
router = APIRouter()
@router.post("/v1/webhooks/stripe")
async def stripe_webhook(sig: str, expected: str):
    return {"verified": hmac.compare_digest(sig, expected)}
`,
    );
    writeRel(repo, 'public/.well-known/security.txt', 'Contact: mailto:security@clinical.example\n');

    const baseline = runDeterministicAudit({ cwd: repo });
    expect(baseline.manifest.metadata.component.name).toBe('clinical-copilot-api');
    expect(baseline.manifest.crxo.postureSummary.readinessScore).toBe(100);
    expect(baseline.subprocessors.some((s) => s.name === 'Anthropic')).toBe(true);
    expect(baseline.subprocessors.some((s) => s.name === 'LiteLLM')).toBe(true);

    // Introduce model + unpinned MCP drift and verify diffAiTrustManifests flags buyer controls
    writeRel(
      repo,
      'app/api/chat.py',
      `from fastapi import APIRouter
router = APIRouter()
@router.post("/v1/chat")
async def chat_endpoint():
    return {"model": "gpt-4o-2024-11-20", "max_tokens": 1024}
`,
    );
    writeRel(
      repo,
      '.mcp.json',
      JSON.stringify({
        mcpServers: {
          slack: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-slack'] },
        },
      }),
    );

    const updated = runDeterministicAudit({ cwd: repo });
    const diff = diffAiTrustManifests(baseline.manifest, updated.manifest);
    expect(diff.hasDrift).toBe(true);
    expect(diff.hasRegressions).toBe(true);
    expect(diff.impactedCaiqControls).toContain('MDS-03');
    expect(diff.impactedCaiqControls).toContain('MCP-02');
  });

  it('scans a pure Rust Axum + Rig/async-openai + Zed context_servers repository cleanly', () => {
    const repo = makeTempRepo();
    writeRel(
      repo,
      'Cargo.toml',
      `[package]
name = "agent-gateway-rs"
version = "0.2.1"
edition = "2024"

[dependencies]
axum = "0.8"
rig-core = "0.9.1"
async-openai = "0.27.2"
rmcp = "0.1.5"
qdrant-client = "1.13.0"
tower_governor = "0.6.0"
hmac = "0.12"
`,
    );
    writeRel(repo, 'Cargo.lock', 'version = 4\n');
    writeRel(repo, '.gitignore', 'target/\n.env\n.env.*\n');
    writeRel(repo, '.agentignore', '.env\n.env.*\n*.pem\n*.key\n');
    writeRel(repo, '.env.example', 'OPENAI_API_KEY=\nAWS_REGION=us-west-2\n');
    writeRel(
      repo,
      'crxo.config.json',
      JSON.stringify({
        organizationName: 'Rust Gateway Systems',
        projectSlug: 'agent-gateway-rs',
        dataResidency: { primaryRegion: 'us-west-2', aiInferenceRegion: 'us-west-2' },
        llmPolicies: { zeroDataRetention: true, trainingOptOut: true },
      }),
    );
    writeRel(
      repo,
      '.zed/settings.json',
      JSON.stringify({
        context_servers: {
          postgres: {
            command: {
              path: 'npx',
              args: ['-y', '@modelcontextprotocol/server-postgres@0.6.2'],
              env: { DATABASE_URL: '${DATABASE_URL}' },
            },
          },
        },
      }),
    );
    writeRel(
      repo,
      'migrations/0001_init.sql',
      `create table public.runs (id uuid primary key, tenant_id uuid references public.tenants(id) on delete cascade);
alter table public.runs enable row level security;`,
    );
    writeRel(
      repo,
      'src/routes/webhooks.rs',
      `use axum::{routing::post, Router};
pub fn router() -> Router {
    Router::new().route("/v1/webhooks/stripe", post(handle_webhook))
}
async fn handle_webhook(mac: hmac::Hmac<sha2::Sha256>, sig: &[u8]) -> &'static str {
    let _ = mac.verify_slice(sig);
    "claude-sonnet-4-5-20250929"
}
`,
    );
    writeRel(repo, 'public/.well-known/security.txt', 'Contact: mailto:sec@gateway.rs\n');

    const res = runDeterministicAudit({ cwd: repo });
    expect(res.manifest.metadata.component.name).toBe('agent-gateway-rs');
    expect(res.manifest.crxo.postureSummary.readinessScore).toBe(100);
    expect(res.manifest.crxo.postureSummary.blockersCount).toBe(0);
    expect(res.subprocessors.some((s) => s.name === 'Rig (Rust Agent Framework)')).toBe(true);
    expect(res.subprocessors.some((s) => s.name === 'Rust MCP SDK (rmcp)')).toBe(true);
    expect(res.subprocessors.some((s) => s.name === 'Qdrant')).toBe(true);
    expect(res.mcpServers).toHaveLength(1);
    expect(res.mcpServers[0]?.versionPinned).toBe(true);
  });
});
