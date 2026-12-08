import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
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
