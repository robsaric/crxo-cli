import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { CycloneDxAiBomSchema, PreviewCreateRequestSchema } from '@crxo/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { executeAuditCommand } from '../commands/audit';
import { executePreviewCommand } from '../commands/preview';
import { executePublishCommand } from '../commands/publish';
import { runDeterministicAudit } from '../scanner';

let tmp: string;
let cwd: string;
let home: string;
const apiBaseUrl = 'https://example.invalid';
const preview = () => executePreviewCommand({ cwd, apiBaseUrl, openBrowser: false, refSource: 'partner' });
const git = (...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
const send = vi.fn(async (_url: string, _init: RequestInit) => Response.json({
  id: 'example', shortCode: 'abc', previewUrl: apiBaseUrl + '/p/abc', expiresAt: '2030-01-01',
}));
function commit(name: string, ai = true) {
  fs.writeFileSync(path.join(cwd, 'package.json'), JSON.stringify({
    name, dependencies: ai ? { openai: '1.0.0' } : {},
  }));
  git('add', 'package.json');
  git('-c', 'user.name=Fixture', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false',
    'commit', '--quiet', '-m', 'fixture');
  return git('rev-parse', 'HEAD');
}
const uploaded = () => JSON.parse(String(send.mock.calls[0]![1].body));

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-preview-'));
  cwd = path.join(tmp, 'project');
  home = path.join(tmp, 'home');
  fs.mkdirSync(cwd);
  fs.mkdirSync(home);
  git('init', '--quiet');
  send.mockClear();
  vi.spyOn(os, 'homedir').mockReturnValue(home);
  vi.stubGlobal('fetch', send);
  vi.spyOn(process.stdout, 'write').mockReturnValue(true);
  vi.spyOn(process.stderr, 'write').mockReturnValue(true);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('preview and publication safeguards', () => {
  it('rescans HEAD after an audit and a new commit, ignoring a valid older manifest', async () => {
    commit('before');
    const stale = runDeterministicAudit({ cwd }).manifest;
    fs.mkdirSync(path.join(cwd, '.crxo'));
    fs.writeFileSync(path.join(cwd, '.crxo/ai-trust.json'), JSON.stringify(stale));
    fs.writeFileSync(path.join(cwd, 'AI-TRUST.md'), 'previous report');
    const sha = commit('after');
    expect(await preview()).toBe(0);
    expect(uploaded()).toMatchObject({
      refSource: 'partner',
      manifest: { metadata: { component: { name: 'after' } }, crxo: { commitSha: sha, provenance: { source: 'git-commit' } } },
    });
    expect(fs.readFileSync(path.join(cwd, 'AI-TRUST.md'), 'utf8')).toBe('previous report');
  });

  // The buyer request crxo.com/mcp writes asks a vendor to run only this command
  // and reply with the link it prints.
  it('runs a buyer request on a repo with blockers: sends the ref, prints the link, writes nothing in the repo', async () => {
    commit('app');
    expect(runDeterministicAudit({ cwd, commit: 'HEAD' }).manifest.crxo.postureSummary.blockersCount).toBeGreaterThan(0);

    expect(await executePreviewCommand({ cwd, apiBaseUrl, openBrowser: false, refSource: 'buyer-mcp:pippen.ai' })).toBe(0);
    expect(uploaded()).toMatchObject({ refSource: 'buyer-mcp:pippen.ai' });
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining('read it for 48 hours'));
    expect(git('status', '--porcelain', '--ignored')).toBe('');
  });

  it('keeps dirty changes unbound and leaves legacy credentials untouched with a warning', async () => {
    commit('before');
    fs.writeFileSync(path.join(cwd, 'package.json'), '{"name":"draft","dependencies":{"openai":"1.0.0"}}');
    fs.mkdirSync(path.join(cwd, '.crxo'));
    const legacy = path.join(cwd, '.crxo/credentials.json');
    fs.writeFileSync(legacy, 'old-claim');
    git('add', '.crxo/credentials.json');
    expect(await preview()).toBe(0);
    expect(uploaded().manifest.crxo).toMatchObject({ commitSha: 'unknown', provenance: { source: 'working-copy' } });
    expect(uploaded().manifest.metadata.component.name).toBe('draft');
    expect(fs.readFileSync(legacy, 'utf8')).toBe('old-claim');
    expect(process.stderr.write).toHaveBeenCalledWith(expect.stringContaining('Legacy'));
  });

  it('keeps each token outside Git, posts its digest and never prints the token', async () => {
    commit('app');
    expect(await preview()).toBe(0);
    const dir = path.join(home, '.crxo/claims');
    const file = path.join(dir, fs.readdirSync(dir)[0]!);
    const { claimToken } = JSON.parse(fs.readFileSync(file, 'utf8'));
    expect(uploaded().claimTokenHash).toBe(createHash('sha256').update(claimToken).digest('hex'));
    expect(JSON.stringify(send.mock.calls)).not.toContain(claimToken);
    expect(JSON.stringify(vi.mocked(process.stdout.write).mock.calls)).not.toContain(claimToken);
    if (process.platform !== 'win32') expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    expect(await preview()).toBe(0);
    expect(fs.readdirSync(dir)).toHaveLength(2);
    expect(git('status', '--porcelain')).toBe('');
  });

  // The skill says preview sends the sanitized manifest (what .crxo/ai-trust.json holds) and no
  // source code. Each marker sits only in source text: a comment, a string, a .env value, an MCP
  // config value and an agent instruction file. The test fails if a marker or a source line
  // reaches the request.
  it('sends the manifest an audit writes and no source text', async () => {
    const source = [
      "import OpenAI from 'openai';",
      '// marker-comment-5d1f explains how a reply is drafted',
      'const client = new OpenAI();',
      'export async function draftReply(ticket: string) {',
      "  const style = 'marker-literal-9c2e keep replies short';",
      "  return client.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'system', content: style }, { role: 'user', content: ticket }] });",
      '}',
    ].join('\n') + '\n';
    const files: Record<string, string> = {
      'src/reply.ts': source,
      '.env.example': 'OPENAI_API_KEY=marker-env-example-3a7b\n',
      '.mcp.json': JSON.stringify({ mcpServers: { files: {
        command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@0.6.2', '.'],
        env: { FILES_ROOT_LABEL: 'marker-mcp-env-62d0' },
      } } }, null, 2) + '\n',
      'CLAUDE.md': '# Notes\n\nmarker-agent-note-8b4e: answer in short sentences.\n',
      '.gitignore': '.env\n',
    };
    for (const [file, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(cwd, file)), { recursive: true });
      fs.writeFileSync(path.join(cwd, file), text);
    }
    fs.writeFileSync(path.join(cwd, '.env'), 'OPENAI_API_KEY=marker-dotenv-41e8\n');
    git('add', '.');
    const sha = commit('app');

    executeAuditCommand({ cwd, commit: 'HEAD', json: false, writeOutputs: true });
    const written = JSON.parse(fs.readFileSync(path.join(cwd, '.crxo/ai-trust.json'), 'utf8'));
    expect(await preview()).toBe(0);
    expect(send).toHaveBeenCalledTimes(1);
    const [url, init] = send.mock.calls[0]!;
    expect(url).toBe(`${apiBaseUrl}/api/v1/previews`);

    // The body is the manifest, the claim digest and the ref, and nothing else.
    const body = PreviewCreateRequestSchema.parse(uploaded());
    expect(Object.keys(uploaded()).sort()).toEqual(['claimTokenHash', 'manifest', 'refSource']);
    const sameScan = (m: ReturnType<typeof CycloneDxAiBomSchema.parse>) => ({
      ...m, serialNumber: '', metadata: { ...m.metadata, timestamp: '' }, crxo: { ...m.crxo, scannedAt: '' },
    });
    expect(body.manifest.crxo.commitSha).toBe(sha);
    expect(sameScan(body.manifest)).toEqual(sameScan(CycloneDxAiBomSchema.parse(written)));

    const request = [String(url), JSON.stringify(init.headers), String(init.body)].join('\n');
    for (const marker of ['marker-comment-5d1f', 'marker-literal-9c2e', 'marker-env-example-3a7b',
      'marker-dotenv-41e8', 'marker-mcp-env-62d0', 'marker-agent-note-8b4e']) {
      expect(request).not.toContain(marker);
    }
    for (const line of source.split('\n').map((l) => l.trim()).filter((l) => l.length >= 16)) {
      expect(request).not.toContain(line);
      expect(request).not.toContain(JSON.stringify(line).slice(1, -1));
    }
  });

  it('can explicitly share HEAD despite local edits and explains ownership only on enabled hosts', async () => {
    const sha = commit('committed');
    git('remote', 'add', 'origin', 'git@github.com:example/repo.git');
    fs.writeFileSync(path.join(cwd, 'package.json'), '{}');
    send.mockResolvedValueOnce(Response.json({
      id: 'example', shortCode: 'abc', previewUrl: apiBaseUrl + '/p/abc',
      expiresAt: '2030-01-01', snapshotsAvailable: true,
    }));
    expect(await executePreviewCommand({ cwd, apiBaseUrl, commit: 'HEAD', openBrowser: false })).toBe(0);
    expect(uploaded().manifest.crxo.commitSha).toBe(sha);
    expect(uploaded().manifest.metadata.component.name).toBe('committed');
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining('verify ownership with GitHub'));
    await expect(executePreviewCommand({ cwd, apiBaseUrl, commit: 'HEAD', withSarifPath: 'external' })).rejects.toThrow(/without external/);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it('rejects a claim directory in another checkout before upload', async () => {
    commit('app');
    fs.mkdirSync(path.join(home, '.git'));
    await expect(preview()).rejects.toThrow(/outside a repository/);
    expect(send).not.toHaveBeenCalled();
  });

  it('refuses both uploads without AI evidence, even if an older AI manifest exists', async () => {
    commit('before');
    const stale = runDeterministicAudit({ cwd }).manifest;
    fs.mkdirSync(path.join(cwd, '.crxo'));
    fs.writeFileSync(path.join(cwd, '.crxo/ai-trust.json'), JSON.stringify(stale));
    commit('after', false);
    expect(await preview()).toBe(1);
    expect(await executePublishCommand({ cwd, apiBaseUrl, token: 'fixture' })).toBe(1);
    expect(send).not.toHaveBeenCalled();
  });

  it('publish succeeds once the report is updated, open blockers included, and fails a refused push', async () => {
    const sha = commit('app');
    git('remote', 'add', 'origin', 'git@github.com:example/repo.git');
    const blockers = runDeterministicAudit({ cwd, commit: 'HEAD' }).manifest.crxo.postureSummary.blockersCount;
    expect(blockers).toBeGreaterThan(0);

    send.mockResolvedValueOnce(Response.json({ slug: 'app', commitSha: sha, passportUrl: apiBaseUrl + '/trust/app' }));
    expect(await executePublishCommand({ cwd, apiBaseUrl, token: 'fixture' })).toBe(0);
    expect(uploaded()).toMatchObject({ slug: 'app', commitSha: sha });
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining(`Blockers:     ${blockers}`));
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining('To fail a build on blockers, run: npx @crxo/cli audit'));

    send.mockResolvedValueOnce(Response.json({ error: 'Invalid CRXO CI token.' }, { status: 401 }));
    expect(await executePublishCommand({ cwd, apiBaseUrl, token: 'fixture' })).toBe(1);
    expect(process.stderr.write).toHaveBeenCalledWith(expect.stringContaining('Failed to publish CRXO manifest (401)'));
  });
});
