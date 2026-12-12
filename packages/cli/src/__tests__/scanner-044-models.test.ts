import { describe, expect, it, vi } from 'vitest';
import { finding, OPENAI_PKG } from './scan-repo';

// Each scan makes and commits a small Git repository; several scans run per test.
vi.setConfig({ testTimeout: 60_000 });

describe('CRXO-002 flags model settings', () => {
  const crxo002 = (files: Record<string, string>) => finding(files, 'CRXO-002');

  it('keeps a model default in a function that happens to be named search', () => {
    expect(crxo002({
      'rag/search.py': 'def search(query, model="gpt-4o-mini"):\n    return client.chat.completions.create(model=model, messages=[])\n',
    }).passed).toBe(false);
    expect(crxo002({
      'src/search.ts': "export async function search(query: string, model = 'gpt-4o-mini') {\n  return client.chat.completions.create({ model, messages: [] });\n}\n",
    }).passed).toBe(false);
  });

  it('keeps a tokenizer constant that is exported, used elsewhere, or used by a model on the same line', () => {
    expect(crxo002({
      'src/config.ts': "import { encoding_for_model } from 'tiktoken';\nexport const MODEL = 'gpt-4o-mini';\nexport const enc = encoding_for_model(MODEL);\n",
      'src/chat.ts': "import { MODEL } from './config';\nexport const ask = (q: string) => client.chat.completions.create({ model: MODEL, messages: [] });\n",
    }).passed).toBe(false);
    expect(crxo002({
      'app/config.py': 'import tiktoken\n\nDEFAULT_MODEL = "gpt-4o"\n\n# Encoder for counting prompt tokens.\nENCODER = tiktoken.encoding_for_model(DEFAULT_MODEL)\n',
      'app/agent.py': 'from app.config import DEFAULT_MODEL\n\ndef ask(q):\n    return client.chat.completions.create(model=DEFAULT_MODEL, messages=[])\n',
    }).passed).toBe(false);
    expect(crxo002({
      'app/a.py': 'import tiktoken\nMODEL = "gpt-4o"; llm = ChatOpenAI(model=MODEL)\n\n\n\nENC = tiktoken.encoding_for_model(MODEL)\n',
    }).passed).toBe(false);
  });

  it('reads JSX text as text: closing tags, apostrophes, URLs and /v1/* do not hide a setting', () => {
    for (const [file, source] of [
      ['src/Picker.tsx', 'export const P = () => (\n  <div>\n    <label>Model</label><Select defaultValue="gpt-4o" />\n  </div>\n);\n'],
      ['src/Opts.tsx', 'export const O = () => (\n  <select>\n    <option value="x">X</option><option value="gpt-4o">GPT-4o</option>\n  </select>\n);\n'],
      ['src/Help.tsx', 'export const Help = () => <p>Requests to /v1/* go to OpenAI</p>;\n\nexport const config = { model: "gpt-4o" };\n'],
      ['src/P.tsx', "export const P = () => <p>It's here</p>; export const m = { model: 'gpt-4o' };\n"],
      ['src/S.tsx', 'export const S = () => (\n  <p>See https://openai.com <Select defaultValue="gpt-4o" /></p>\n);\n'],
      ['src/view.jsx', 'export const V = () => <div>It\'s <b>bold</b></div>;\nexport const model = "gpt-4o";\n'],
    ] as const) {
      expect(crxo002({ [file]: source }).passed, file).toBe(false);
    }
  });

  it('keeps model settings that the run judged true', () => {
    for (const [file, source] of [
      ['frontend/src/state/useUiState.js', 'export const ui = { preferredModel: "claude-sonnet-4-5", theme: "dark" };\n'],
      ['main.py', 'llm = init_chat_model("gpt-3.5-turbo", model_provider="openai")\n'],
      ['client.ts', 'const model = selectedAgent.model === "Auto" ? "gpt-4o-mini" : selectedAgent.model;\n'],
      ['vlm_service.py', 'model = config.get("model", "claude-sonnet-4-20250514")\n'],
      ['configs.py', 'CFG = {\n    "AOAI_ORCHESTRATOR_LLM_MODEL_NAME": "o3",\n}\n'],
      ['loop.ts', "const options = [{ id: 'claude-haiku-4-5', name: 'Claude Haiku 4.5 (fast)' }];\n"],
      ['src/testing/providers/http.ts', "const body = { model: target.model ?? 'gpt-4' };\n"],
      ['cmd_agent.py', '_MODEL_CHOICES = ["claude-haiku-4-5", "gpt-4o", "gpt-4.1"]\n'],
    ] as const) {
      expect(crxo002({ [file]: source }).passed, file).toBe(false);
    }
  });
});

describe('CRXO-003 fails a call that may store data', () => {
  const crxo003 = (source: string, file = 'chat.ts') => finding({ 'package.json': OPENAI_PKG, [file]: source }, 'CRXO-003');
  const aiSdk = (version: string, files: Record<string, string>) =>
    finding({ 'package.json': JSON.stringify({ name: 'x', dependencies: { '@ai-sdk/openai': version, ai: '^5.0.0' } }), ...files }, 'CRXO-003');

  it('fails every Responses call shape that omits store: false', () => {
    const rule = crxo003('const r = await this.openai.responses.create({ model, input });\n');
    expect(rule.passed).toBe(false);
    expect(rule.evidenceFiles).toEqual(['chat.ts:1']);
    expect(crxo003('resp = self._c.responses.create(**kwargs)\n', 'clients.py').passed).toBe(false);
    expect(crxo003("const r = await client.responses.parse({ model: 'gpt-4o-2024-08-06', input, text: { format } });\n").passed).toBe(false);
    expect(crxo003("const s = client.responses.stream({ model: 'gpt-4o-2024-08-06', input });\n").passed).toBe(false);
    expect(crxo003('r = client.responses.parse(model="gpt-4o-2024-08-06", input="hi", text_format=Out)\n', 'a.py').passed).toBe(false);
    expect(crxo003('raw = client.responses.with_raw_response.create(model="gpt-4o-2024-08-06", input="hi")\n', 'a.py').passed).toBe(false);
    expect(crxo003('raw = client.responses.with_raw_response.create(model="gpt-4o-2024-08-06", input="hi", store=False)\n', 'a.py').passed).toBe(true);
  });

  it('still reads a Responses call below JSX text that holds /v1/*', () => {
    const source = "import OpenAI from 'openai';\nconst client = new OpenAI();\nexport const Help = () => <p>Requests to /v1/* go to OpenAI</p>;\n\nexport async function ask(input: string) {\n  return client.responses.create({ model: 'gpt-4o', input });\n}\n";
    expect(crxo003(source, 'src/Help.tsx').passed).toBe(false);
  });

  it('fails a Chat Completions call that sets store: true', () => {
    expect(crxo003("const r = await client.chat.completions.create({ model: 'gpt-5.5', messages, store: true });\n").passed).toBe(false);
  });
});

describe('CRXO-004 blocks a consumer proxy host', () => {

  it('still blocks inference through a consumer proxy host, written in a URL or kept in a constant', () => {
    expect(finding({ 'src/ai.ts': "const client = new OpenAI({ baseURL: 'https://api.openai-proxy.com/v1' });\n" }, 'CRXO-004').passed).toBe(false);
    expect(finding({ 'src/ai.ts': "const client = new OpenAI({ baseURL: 'https://one-api.example.com/v1' });\n" }, 'CRXO-004').passed).toBe(false);
    expect(finding({
      'src/ai.ts': "const PROXY_HOST = 'api.openai-proxy.com';\nexport const client = new OpenAI({ baseURL: `https://${PROXY_HOST}/v1` });\n",
    }, 'CRXO-004').passed).toBe(false);
  });

  it('reads the same files 0.4.3 read: a tests folder is not skipped on this blocker check', () => {
    expect(finding({ 'tests/ai.ts': "const client = new OpenAI({ baseURL: 'https://api.openai-proxy.com/v1' });\n" }, 'CRXO-004').passed).toBe(false);
  });
});

describe('CRXO-005 does not count a region that is not set in code', () => {
  const crxo005 = (files: Record<string, string>) => finding(files, 'CRXO-005');

  it('does not count a region named in a docstring, a help string, a list, a log call or a Rust test', () => {
    for (const [file, source] of [
      ['src/client.py', 'import boto3\n\ndef make_client():\n    """Example: boto3.client("s3", region_name="us-east-1")."""\n    return boto3.client("s3")\n'],
      ['src/cli.py', 'parser.add_argument("--region", help="AWS region, e.g. us-east-1")\n'],
      ['src/regions.ts', "export const AWS_REGIONS = ['us-east-1', 'us-west-2', 'eu-west-1'];\n"],
      ['app.py', 'import logging\n\nlogging.info("region", "us-east-1")\n'],
      ['src/config.rs', 'pub fn region() -> String { std::env::var("AWS_REGION").unwrap() }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn reads() {\n        let region = super::region();\n        assert_eq!(region, "us-east-1");\n    }\n}\n'],
    ] as const) {
      expect(crxo005({ [file]: source }).passed, file).toBe(false);
    }
  });

  it('does not count a region in data: quoted keys in fixtures, mock replies, benchmark rows and child env maps', () => {
    for (const [file, source] of [
      ['scripts/object_storage_fixtures.py', "BUCKET = {'bucket': 'synthetic', 'region': 'us-east-1', 'endpoint': 'http://127.0.0.1'}\n"],
      ['sdk/schema/base.py', "region: str = Field(description=\"Provider settings, e.g., 'region': 'us-east-1'\")\n"],
      ['eval/simulators.py', 'def describe():\n    return {"region": "us-east-1", "status": "ok"}\n'],
      ['bench/drift.py', 'ROWS = [{"name": "a", "region": "us-east-1"}]\n'],
      ['sinks/hermetic.py', 'env = {"AWS_REGION": "us-east-1", "AWS_ENDPOINT_URL": "http://127.0.0.1:4566"}\n'],
    ] as const) {
      expect(crxo005({ [file]: source }).passed, file).toBe(false);
    }
  });

  it('still fails when the only region is in a test file, or there is none', () => {
    expect(crxo005({ 'tests/providers.ts': "const cfg = { region: 'us-east-1' };\n" }).passed).toBe(false);
    expect(crxo005({ 'app.py': 'print("hello")\n' }).passed).toBe(false);
  });
});
