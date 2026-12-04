import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runDeterministicAudit } from '../scanner';
import { issueReceipt, verifyReceipt } from '../commands/receipt';

let tmp: string;
let cwd: string;
let out: string;
const repository = 'github.com/example/fixture';
const git = (...args: string[]) => execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim();
const issue = (commit: string) => issueReceipt({ cwd, receiptId: 'receipt-0', repository, organization: 'Test supplier', commit, out });
function initRepo() {
  git('init', '--quiet');
  git('remote', 'add', 'origin', 'https://' + repository + '.git');
  fs.writeFileSync(path.join(cwd, 'package.json'), '{"name":"committed-app","dependencies":{"openai":"1.0.0"}}');
  fs.writeFileSync(path.join(cwd, '.gitignore'), 'ignored.ts\n');
  git('add', '.');
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'fixture');
  return git('rev-parse', 'HEAD');
}
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-proof-test-'));
  cwd = path.join(tmp, 'repo');
  out = path.join(tmp, 'receipt');
  fs.mkdirSync(cwd);
});
afterEach(() => {
  if (path.dirname(tmp) === os.tmpdir() && path.basename(tmp).startsWith('crxo-proof-test-')) fs.rmSync(tmp, { recursive: true, force: true });
});

describe('offline commit receipts', () => {
  it(
    'keeps non-Git, unborn, dirty and external inputs out of commit evidence',
    () => {
    expect(runDeterministicAudit({ cwd }).manifest.crxo.provenance?.source).toBe('working-copy');
    git('init', '--quiet');
    expect(runDeterministicAudit({ cwd }).manifest.crxo.commitSha).toBe('unknown');
    expect(() => issue('0'.repeat(40))).toThrow();
    const commit = initRepo();
    expect(runDeterministicAudit({ cwd }).manifest.crxo.commitSha).toBe(commit);
    fs.writeFileSync(path.join(cwd, 'ignored.ts'), 'console.log(prompt);');
    fs.writeFileSync(path.join(cwd, 'package.json'), '{"name":"dirty-app"}');
    fs.writeFileSync(path.join(cwd, 'new.ts'), 'console.log(prompt);');
    const draft = runDeterministicAudit({ cwd }).manifest;
    expect(draft.crxo.commitSha).toBe('unknown');
    expect(draft.metadata.component.name).toBe('dirty-app');
    expect(() => issue(commit)).toThrow(/clean/);
    const pinned = runDeterministicAudit({ cwd, commit }).manifest;
    expect(pinned.metadata.component.name).toBe('committed-app');
    expect(pinned.crxo.provenance).toEqual({ source: 'git-commit', tree: git('rev-parse', 'HEAD^{tree}') });
    expect(pinned.crxo.findings.find(f => f.ruleId === 'CRXO-012')?.passed).toBe(true);
    expect(() => runDeterministicAudit({ cwd, commit, withPromptfooPath: 'report.json' })).toThrow(/external/i);
  }, 15_000);

  it('pins the signer, repository, exact BOM and validity window, and preserves the original receipt', () => {
    const commit = initRepo();
    const p = issue(commit);
    const options = { dir: out, commit, repository, keyId: p.keyId };
    expect(verifyReceipt(options)).toMatchObject({ status: 'current', checks: 26, commit });
    expect(verifyReceipt({ ...options, commit: 'a'.repeat(40) }).status).toBe('superseded');
    expect(verifyReceipt({ ...options, revoked: [p.receiptId] }).status).toBe('revoked');
    expect(verifyReceipt({ ...options, now: new Date(p.expiresAt) }).status).toBe('expired');
    expect(() => verifyReceipt({ ...options, keyId: '0'.repeat(64) })).toThrow(/pinned key/);
    expect(() => verifyReceipt({ ...options, repository: 'github.com/other/repo' })).toThrow();
    expect(() => issue(commit)).toThrow(/exist/i);
    const receipt = path.join(out, 'receipt.json');
    const original = fs.readFileSync(receipt, 'utf8');
    const envelope = JSON.parse(original);
    envelope.payload.organization = 'Another supplier';
    fs.writeFileSync(receipt, JSON.stringify(envelope));
    expect(() => verifyReceipt(options)).toThrow(/signature/);
    fs.writeFileSync(receipt, original);
    fs.appendFileSync(path.join(out, 'ai-trust.json'), ' ');
    expect(() => verifyReceipt(options)).toThrow(/digest/);
  });
});
