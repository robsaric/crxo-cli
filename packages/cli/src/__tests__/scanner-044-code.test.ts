import { describe, expect, it, vi } from 'vitest';
import { finding, OPENAI_PKG } from './scan-repo';

// Each scan makes and commits a small Git repository; several scans run per test.
vi.setConfig({ testTimeout: 60_000 });

describe('CRXO-012 flags a logged prompt', () => {
  const crxo012 = (file: string, source: string) => finding({ [file]: source }, 'CRXO-012');

  it('flags pretty printers, rich consoles and wrappers that only truncate or clean the text', () => {
    expect(crxo012('agent.py', 'from pprint import pprint\npprint(messages)\n').passed).toBe(false);
    expect(crxo012('agent.py', 'import rich\nrich.print(messages)\n').passed).toBe(false);
    expect(crxo012('agent.py', 'from rich.console import Console\nconsole = Console()\nconsole.print(messages)\n').passed).toBe(false);
    expect(crxo012('agent.py', 'logger.info(strip_special_tokens(completion))\n').passed).toBe(false);
    expect(crxo012('agent.py', 'logger.debug("prompt: %s", truncate_to_max_tokens(prompt))\n').passed).toBe(false);
  });

  it('flags a slice of a prompt held under a longer name, handed to a logger', () => {
    const source = 'import logging\nlogger = logging.getLogger(__name__)\n\ndef render(full_prompt):\n    logger.debug(f"Full prompt (first 500 chars): {full_prompt[:500]}")\n';
    expect(crxo012('gen/image.py', source).passed).toBe(false);
    // A field read from such a name, an attribute or a call, and a print, are not that.
    expect(crxo012('hook.py', 'def update(pending_prompts):\n    logger.info(f"selected {pending_prompts[\'total_selected\']}")\n').passed).toBe(true);
    expect(crxo012('bench.py', 'def run(task):\n    logger.info(f"task {task.get_prompt()} {task.task_prompt}")\n').passed).toBe(true);
    expect(crxo012('src/events.rs', 'fn on(failed_messages: Counts) { tracing::debug!(publish = failed_messages.publish, "failed"); }\n').passed).toBe(true);
  });
});

describe('CRXO-014 flags a tracing SDK', () => {

  it('still flags a tracing SDK in runtime dependencies', () => {
    const pyproject = '[project]\nname = "x"\ndependencies = [\n  "langfuse>=4.0.0,<5.0.0",\n]\n';
    expect(finding({ 'src/core/pyproject.toml': pyproject }, 'CRXO-014').passed).toBe(false);
    expect(finding({ 'requirements.txt': 'langchain\nlangsmith\n' }, 'CRXO-014').passed).toBe(false);
  });
});

describe('CRXO-016 reads the webhook route file', () => {
  const crxo016 = (files: Record<string, string>) => finding({ 'package.json': '{"name":"x","dependencies":{"next":"15.0.0"}}\n', ...files }, 'CRXO-016');
  const ROUTE = 'app/api/webhooks/stripe/route.ts';

  it('keeps every webhook-named file in a route folder: receivers of every framework, and a helper that only sends webhooks out, as 0.4.3 did', () => {
    for (const [file, source] of [
      ['app/routes/webhooks.py', "from flask import Blueprint, request\nwebhooks_bp = Blueprint('webhooks', __name__)\n\n@webhooks_bp.route('/stripe', methods=['POST'])\ndef stripe_webhook():\n    return {'ok': request.get_json()['type']}\n"],
      ['src/routes/webhooks.ts', "import { Hono } from 'hono';\nexport const webhooks = new Hono();\nwebhooks.post('/stripe', async (c) => c.json(await c.req.json()));\n"],
      ['app/routes/webhooks.stripe.ts', 'export async function action({ request }: ActionFunctionArgs) { const event = await request.json(); await handle(event); return new Response("ok"); }\n'],
      ['src/handlers/stripe-webhook.ts', 'export const handler = async (event: { body: string }) => {\n  const payload = JSON.parse(event.body);\n  return { statusCode: 200, body: payload.id };\n};\n'],
    ] as const) {
      expect(crxo016({ [file]: source }).passed, file).toBe(false);
    }
    expect(crxo016({
      'src/api/webhookHelper.ts': "export async function sendWebhook(url: string, body: unknown) {\n  await fetch(url, { method: 'POST', body: JSON.stringify(body) });\n}\n",
    }).passed).toBe(false);
    expect(crxo016({
      'apps/api/src/utils/webhookHelper.ts': "export async function triggerWebhookEvent(eventType: string, jobId: string) {\n  await WebhookManager.getInstance().triggerEvent(eventType, { job_id: jobId });\n}\n",
    }).passed).toBe(false);
  });

  it('still blocks a receiver that verifies nothing, directly or through its imports', () => {
    expect(crxo016({ [ROUTE]: 'export async function POST(req: Request) { return Response.json({ ok: true }); }\n' }).passed).toBe(false);
    expect(crxo016({
      'app/api/webhooks/github/route.ts': 'import { handle } from "@/lib/github";\nexport const POST = (req: Request) => handle(req);\n',
      'lib/github.ts': 'export async function handle(req: Request) { const body = await req.json(); return Response.json(body); }\n',
    }).passed).toBe(false);
  });
});

describe('CRXO-017 still fails an AI route with no limiter', () => {

  it("still fails an AI route with only a comment, an upstream code, a thread limiter or the provider's error", () => {
    const req = 'openai==1.99.0\nfastapi==0.115.0\n';
    expect(finding({
      'package.json': OPENAI_PKG,
      'app/api/chat/route.ts': "// TODO: rate-limit this endpoint before launch\nexport async function POST(req: Request) { return Response.json(await run(req)); }\n",
    }, 'CRXO-017').passed).toBe(false);
    expect(finding({
      'requirements.txt': req,
      'app/routers/imports.py': '@router.post("/summarize")\nasync def summarize(url: str):\n    try:\n        page = await fetch_link(url)\n    except FetchError as exc:\n        if exc.code in {"daily_limit_exceeded", "rate_limited"}:\n            raise HTTPException(status_code=429, detail=exc.code)\n    return {"summary": page}\n',
    }, 'CRXO-017').passed).toBe(false);
    expect(finding({
      'requirements.txt': req,
      'app/main.py': '@app.on_event("startup")\nasync def startup():\n    anyio.to_thread.current_default_thread_limiter().total_tokens = 100\n\n@app.post("/chat")\nasync def chat(prompt: str):\n    return {"answer": prompt}\n',
    }, 'CRXO-017').passed).toBe(false);
    expect(finding({
      'package.json': OPENAI_PKG,
      'app/api/chat/route.ts': 'export async function POST(req: Request) {\n  try { return Response.json(await run(req)); } catch (e) { if (e instanceof OpenAI.RateLimitError) return new Response("busy", { status: 503 }); throw e; }\n}\n',
    }, 'CRXO-017').passed).toBe(false);
  });
});

describe('CRXO-018 blocks an http dependency URL and a missing lockfile', () => {

  it('does not count pdm.lock as a lockfile, as in 0.4.3', () => {
    const rule = finding({
      'pyproject.toml': '[project]\nname = "x"\ndependencies = ["openai==1.0.0"]\n',
      'pdm.lock': '# pdm lock\n',
    }, 'CRXO-018');
    expect(rule.passed).toBe(false);
    expect(rule.summary).toBe('BLOCKER: No deterministic lockfile (pnpm-lock.yaml, package-lock.json, yarn.lock, uv.lock) committed.');
  });

  it('still blocks an http dependency URL, pnpm overrides included, and a missing lockfile', () => {
    expect(finding({
      'package.json': '{"name":"x","dependencies":{"lib":"git+http://example.com/lib.git"}}\n',
      'package-lock.json': '{"lockfileVersion":3}\n',
    }, 'CRXO-018').passed).toBe(false);
    expect(finding({
      'package.json': '{"name":"x","pnpm":{"overrides":{"lib":"http://example.com/lib.tgz"}}}\n',
      'pnpm-lock.yaml': "lockfileVersion: '9.0'\n",
    }, 'CRXO-018').passed).toBe(false);
    expect(finding({ 'requirements.txt': 'openai==2.0.0\n' }, 'CRXO-018').passed).toBe(false);
  });
});

describe('CRXO-020 does not count a lifetime that is not a retention sweep', () => {

  it('still fails on a cache, signed URL, lease or verifier lifetime next to an unrelated delete', () => {
    const cache = 'import os\nCACHE_TTL = 300\n_cache = {}\ndef get(k):\n    if time.time() - _cache[k][0] > CACHE_TTL:\n        del _cache[k]\n        os.remove(k)\n';
    expect(finding({ 'cache.py': cache }, 'CRXO-020').passed).toBe(false);
    const url = "import fs from 'node:fs';\nconst UPLOAD_URL_TTL = 900;\nexport const sign = (key: string) => { if (Date.now() > UPLOAD_URL_TTL) fs.unlinkSync(key); return getSignedUrl(s3, cmd, { expiresIn: UPLOAD_URL_TTL }); };\n";
    expect(finding({ 'upload.ts': url }, 'CRXO-020').passed).toBe(false);
    const pkce = 'import os\nPENDING_VERIFIER_TTL = 600\ndef prune(store):\n    for k, v in list(store.items()):\n        if time.time() - v > PENDING_VERIFIER_TTL:\n            os.remove(k)\n';
    expect(finding({ 'auth.py': pkce }, 'CRXO-020').passed).toBe(false);
  });

  it('does not read ttl inside another word, or an arrow, as a retention setting', () => {
    expect(finding({ 'src/upload.ts': "import fs from 'node:fs';\nconst THROTTLE_MS = 200;\nlet last = 0;\nexport function send(p: string) {\n  if (Date.now() - last < THROTTLE_MS) return;\n  last = Date.now();\n  fs.unlinkSync(p);\n}\n" }, 'CRXO-020').passed).toBe(false);
    expect(finding({ 'src/tmp.ts': "import fs from 'node:fs';\nconst ttlMs = 1000;\nexport const getTtl = () => ttlMs;\nexport const clean = (d: string) => fs.rmSync(d, { recursive: true });\n" }, 'CRXO-020').passed).toBe(false);
    expect(finding({ 'merge.py': 'import os\nSETTLE_SECONDS = 5\ndef wait(t):\n    if t > SETTLE_SECONDS:\n        os.remove("x")\n' }, 'CRXO-020').passed).toBe(false);
  });

  it('does not count a TTL compared in one function and a delete in another', () => {
    const source = 'import os\nimport time\n\nTTL = 300\n_cache = {}\n\ndef get(k):\n    if time.time() - _cache[k][0] > TTL:\n        del _cache[k]\n\ndef drop_tmp(p):\n    os.remove(p)\n';
    expect(finding({ 'cache.py': source }, 'CRXO-020').passed).toBe(false);
  });
});
