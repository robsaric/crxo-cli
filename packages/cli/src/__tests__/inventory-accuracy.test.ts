import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { hasAiEvidence } from '@crxo/schema';
import { ADVISORY_CRXO_CI_WORKFLOW, advisoryWorkflow } from '../commands/init';
import { runDeterministicAudit } from '../scanner';
import { collectRepoContext } from '../scanner/files';
import { resolveCommit } from '../scanner/git-source';

// What the first pilot repositories showed: the inventory has to match the repo.
const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function repo(files: Record<string, string>, options: { commit?: boolean } = {}) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-inventory-'));
  dirs.push(cwd);
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(cwd, name)), { recursive: true });
    fs.writeFileSync(path.join(cwd, name), content);
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args], { cwd, stdio: 'pipe' });
  git('init', '-q');
  if (options.commit !== false) {
    git('add', '.');
    git('commit', '-qm', 'fixture');
  }
  return { cwd, git };
}

const rule = (cwd: string, id: string) =>
  runDeterministicAudit({ cwd }).manifest.crxo.findings.find((f) => f.ruleId === id)!;

describe('working copy scan follows Git', () => {
  it('never opens a folder Git ignores, and still reads untracked work', () => {
    const { cwd } = repo({
      'package.json': JSON.stringify({ name: 'app', dependencies: { openai: '6.0.0' } }),
      '.gitignore': 'datasets/\n',
    });
    // Ignored: a vendored dataset that happens to hold a manifest with another SDK.
    fs.mkdirSync(path.join(cwd, 'datasets/big'), { recursive: true });
    fs.writeFileSync(path.join(cwd, 'datasets/big/package.json'), JSON.stringify({ dependencies: { '@anthropic-ai/sdk': '1.0.0' } }));
    // Untracked and not ignored: work in progress counts.
    fs.mkdirSync(path.join(cwd, 'services/new'), { recursive: true });
    fs.writeFileSync(path.join(cwd, 'services/new/package.json'), JSON.stringify({ dependencies: { 'groq-sdk': '1.0.0' } }));

    const { manifest } = runDeterministicAudit({ cwd });
    const names = manifest.crxo.subprocessors.map((s) => s.name);
    expect(manifest.crxo.provenance?.source).toBe('working-copy');
    expect(names).toContain('OpenAI');
    expect(names).toContain('Groq');
    expect(names).not.toContain('Anthropic');
  });

  it('still scans a folder that is not a Git repository', () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-plain-'));
    dirs.push(cwd);
    fs.writeFileSync(path.join(cwd, 'package.json'), JSON.stringify({ dependencies: { openai: '6.0.0' } }));
    expect(runDeterministicAudit({ cwd }).manifest.crxo.subprocessors.map((s) => s.name)).toContain('OpenAI');
  });
});

// A first read of a working file is slow on a cold disk. Unchanged files are read
// from Git, so the time a first run takes follows the changes, not the size of the repo.
describe('working copy scan reads unchanged files from Git', () => {
  const src = (sdk: string) => `import sdk from '${sdk}';\nexport default sdk;\n`;
  const sources = (cwd: string, snapshot?: { commit: string; tree: string }) =>
    collectRepoContext(cwd, snapshot).sourceFiles.map((f) => [f.relPath, f.content]);

  function workInProgress() {
    const made = repo({
      'package.json': JSON.stringify({ name: 'app' }),
      'src/same.ts': src('openai'),
      'src/edited.ts': src('openai'),
      'src/removed.ts': src('openai'),
    });
    fs.writeFileSync(path.join(made.cwd, 'src/edited.ts'), src('groq-sdk'));
    fs.rmSync(path.join(made.cwd, 'src/removed.ts'));
    fs.writeFileSync(path.join(made.cwd, 'src/staged.ts'), src('cohere-ai'));
    made.git('add', 'src/staged.ts');
    fs.writeFileSync(path.join(made.cwd, 'src/untracked.ts'), src('@anthropic-ai/sdk'));
    return made;
  }

  it('opens only the files that differ from the last commit', () => {
    const { cwd } = workInProgress();
    const read = vi.spyOn(fs, 'readFileSync');
    const ctx = collectRepoContext(cwd);
    const opened = read.mock.calls.map(([file]) => path.basename(String(file)));

    expect(opened.sort()).toEqual(['edited.ts', 'staged.ts', 'untracked.ts']);
    expect(ctx.provenance).toEqual({ source: 'working-copy' });
    expect(ctx.sourceFiles.map((f) => f.relPath)).toEqual(['src/edited.ts', 'src/same.ts', 'src/staged.ts', 'src/untracked.ts']);
    expect(ctx.sourceFiles[0]!.content).toBe(src('groq-sdk'));
    expect(ctx.sourceFiles[1]!.content).toBe(src('openai'));
    expect(ctx.packageJsonFiles.map((f) => f.relPath)).toEqual(['package.json']);
  });

  it('sees exactly what a commit of the same work would hold', () => {
    const { cwd, git } = workInProgress();
    const before = sources(cwd);
    git('add', '-A');
    git('commit', '-qm', 'work');
    expect(before).toEqual(sources(cwd, resolveCommit(cwd, 'HEAD')));
  });

  it('scans a subfolder of a repository', () => {
    const { cwd } = repo({ 'services/api/src/chat.ts': src('openai'), 'web/src/page.ts': src('groq-sdk') });
    fs.writeFileSync(path.join(cwd, 'services/api/src/new.ts'), src('cohere-ai'));
    const read = vi.spyOn(fs, 'readFileSync');
    expect(sources(path.join(cwd, 'services/api'))).toEqual([['src/chat.ts', src('openai')], ['src/new.ts', src('cohere-ai')]]);
    expect(read.mock.calls.map(([file]) => path.basename(String(file)))).toEqual(['new.ts']);
  });

  it('reads the disk when there is no commit yet', () => {
    const { cwd } = repo({ 'src/chat.ts': src('openai') }, { commit: false });
    expect(sources(cwd)).toEqual([['src/chat.ts', src('openai')]]);
  });

  it('reads the disk when Git cannot serve a file', () => {
    const { cwd, git } = repo({ 'src/chat.ts': src('openai'), 'src/other.ts': src('groq-sdk') });
    fs.writeFileSync(path.join(cwd, 'src/other.ts'), src('cohere-ai'));
    const oid = git('rev-parse', 'HEAD:src/chat.ts').toString().trim();
    fs.rmSync(path.join(cwd, '.git/objects', oid.slice(0, 2), oid.slice(2)), { force: true });
    expect(sources(cwd)).toEqual([['src/chat.ts', src('openai')], ['src/other.ts', src('cohere-ai')]]);
  });
});

// A scan is whole or it stops. Git may hold no copy of a file (a partial clone, a damaged
// object), a sparse checkout may keep it off the disk, and Git can be told to stop
// comparing a file with the disk.
describe('a checkout Git cannot fully serve', () => {
  const pkg = (sdk: string) => JSON.stringify({ name: 'app', dependencies: { [sdk]: '1.0.0' } });
  const twoServices = () => repo({ 'package.json': pkg('openai'), 'services/api/package.json': pkg('groq-sdk') });
  const scan = (cwd: string, commit?: string) => {
    const { manifest } = runDeterministicAudit({ cwd, commit });
    return { source: manifest.crxo.provenance?.source, names: manifest.crxo.subprocessors.map((s) => s.name).sort() };
  };
  function damage(cwd: string, git: (...args: string[]) => Buffer, file: string, objects = path.join(cwd, '.git/objects')) {
    const oid = git('rev-parse', 'HEAD:' + file).toString().trim();
    const object = path.join(objects, oid.slice(0, 2), oid.slice(2));
    fs.chmodSync(object, 0o644);
    fs.writeFileSync(object, 'not a Git object');
  }

  it('reads the disk on a clean tree when a Git object is damaged', () => {
    const { cwd, git } = twoServices();
    damage(cwd, git, 'services/api/package.json');
    expect(scan(cwd)).toEqual({ source: 'working-copy', names: ['Groq', 'OpenAI'] });
  });

  it('refuses a named commit it cannot read in full, and says why', () => {
    const { cwd, git } = twoServices();
    damage(cwd, git, 'services/api/package.json');
    expect(() => scan(cwd, 'HEAD')).toThrow(/^Git cannot read every file in this commit: .* scan a full clone\.$/);
  });

  it('has no disk to read in a bare repository', () => {
    const { cwd, git } = twoServices();
    const bare = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-bare-'));
    dirs.push(bare);
    git('clone', '-q', '--bare', '--no-hardlinks', cwd, bare);
    expect(scan(bare)).toEqual({ source: 'git-commit', names: ['Groq', 'OpenAI'] });
    damage(cwd, git, 'services/api/package.json', path.join(bare, 'objects'));
    expect(() => scan(bare)).toThrow(/^Git cannot read every file/);
  });

  // A sparse checkout that leaves services/ off the disk. Git is then the only place its files live.
  function sparse() {
    const made = twoServices();
    made.git('sparse-checkout', 'init', '--cone');
    made.git('sparse-checkout', 'set', 'web');
    expect(fs.existsSync(path.join(made.cwd, 'services/api/package.json'))).toBe(false);
    return made;
  }

  it('reads from Git the files a sparse checkout leaves out', () => {
    const { cwd } = sparse();
    expect(scan(cwd)).toEqual({ source: 'git-commit', names: ['Groq', 'OpenAI'] });
    fs.writeFileSync(path.join(cwd, 'notes.md'), 'work in progress\n');
    expect(scan(cwd)).toEqual({ source: 'working-copy', names: ['Groq', 'OpenAI'] });
  });

  it('stops on a clean sparse checkout when Git lacks a file that is not on disk', () => {
    const { cwd, git } = sparse();
    damage(cwd, git, 'services/api/package.json');
    expect(() => scan(cwd)).toThrow(/^Git cannot read every file/);
  });

  it('never scores the part of a sparse checkout that is on disk', () => {
    const { cwd, git } = sparse();
    damage(cwd, git, 'services/api/package.json');
    fs.writeFileSync(path.join(cwd, 'notes.md'), 'work in progress\n');
    expect(() => scan(cwd)).toThrow(/^Git cannot read every file/);
  });

  it('scans a checkout that lacks only files no rule reads', () => {
    const { cwd, git } = repo({ 'package.json': pkg('openai'), 'assets/logo.svg': '<svg/>\n' });
    damage(cwd, git, 'assets/logo.svg');
    expect(scan(cwd, 'HEAD')).toEqual({ source: 'git-commit', names: ['OpenAI'] });
  });

  it.each(['--skip-worktree', '--assume-unchanged'])('reads an edit Git was told not to look at (%s)', (flag) => {
    const { cwd, git } = repo({ 'package.json': pkg('openai') });
    git('update-index', flag, 'package.json');
    fs.writeFileSync(path.join(cwd, 'package.json'), pkg('groq-sdk'));
    expect(git('status', '--porcelain').toString()).toBe('');
    expect(scan(cwd)).toEqual({ source: 'working-copy', names: ['Groq'] });
    fs.writeFileSync(path.join(cwd, 'notes.md'), 'work in progress\n');
    expect(scan(cwd)).toEqual({ source: 'working-copy', names: ['Groq'] });
  });
});

describe('MCP servers built on the TypeScript SDK', () => {
  it.each(['@modelcontextprotocol/sdk', '@modelcontextprotocol/server', '@modelcontextprotocol/client', '@modelcontextprotocol/node'])(
    'counts %s as an AI component without calling it a subprocessor',
    (pkg) => {
      const { cwd } = repo({ 'services/mcp/package.json': JSON.stringify({ name: 'mcp', dependencies: { [pkg]: '2.3.1' } }) });
      const { manifest } = runDeterministicAudit({ cwd });
      expect(hasAiEvidence(manifest)).toBe(true);
      expect(manifest.components.some((c) => c.type === 'library' && c.name === pkg)).toBe(true);
      expect(manifest.crxo.subprocessors.map((s) => s.name)).not.toContain('MCP TypeScript SDK');
    },
  );
});

describe('store: false is read from the whole call', () => {
  const call = (body: string) => `import OpenAI from 'openai';\nconst client = new OpenAI();\nexport const ask = (input: unknown) => client.chat.completions.create(${body});\n`;
  const pkg = JSON.stringify({ name: 'app', dependencies: { openai: '6.0.0' } });

  it('finds the flag after a nested call', () => {
    const { cwd } = repo({
      'package.json': pkg,
      'src/chat.ts': call("{ model: 'gpt-4o', messages: [{ role: 'user', content: String(input) }], store: false }"),
    });
    expect(rule(cwd, 'CRXO-003').passed).toBe(true);
  });

  it('still flags a call with no flag, even when a later call has one', () => {
    const { cwd } = repo({
      'package.json': pkg,
      'src/chat.ts': call("{ model: 'gpt-4o', messages: [] }") + 'export const later = () => client.responses.create({ store: false });\n',
    });
    const finding = rule(cwd, 'CRXO-003');
    expect(finding.passed).toBe(false);
    expect(finding.evidenceFiles.join(' ')).toContain('src/chat.ts:3');
  });
});

describe('advisory workflow', () => {
  it('shows one clearly named check per pull request', () => {
    expect(ADVISORY_CRXO_CI_WORKFLOW).toContain('  crxo-review:\n    name: CRXO AI release review\n');
    // Pushes are limited by the trigger, so no skipped twin appears on branch pushes.
    expect(ADVISORY_CRXO_CI_WORKFLOW).toContain('branches: [main, master]');
    expect(ADVISORY_CRXO_CI_WORKFLOW).not.toContain("branches: ['**']");
    expect(ADVISORY_CRXO_CI_WORKFLOW).not.toContain('default_branch');
  });

  it('uses the default branch the repository really has', () => {
    const { cwd, git } = repo({ 'README.md': 'x' });
    expect(advisoryWorkflow(cwd)).toContain('branches: [main, master]');
    git('update-ref', 'refs/remotes/origin/trunk', 'HEAD');
    git('symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/trunk');
    expect(advisoryWorkflow(cwd)).toContain("branches: ['trunk']");
    expect(advisoryWorkflow(cwd)).not.toContain('[main, master]');
  });
});
