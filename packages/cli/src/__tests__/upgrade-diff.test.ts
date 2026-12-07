import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AiTrustManifest } from '@crxo/schema';
import { executeDiffCommand } from '../commands/diff';
import { runDeterministicAudit } from '../scanner';

let cwd: string;
let historical: AiTrustManifest;
const file = '.crxo/ai-trust.json';
const git = (...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
const write = (name: string, value: unknown) => fs.writeFileSync(path.join(cwd, name), JSON.stringify(value));
function commit() {
  git('add', '.');
  git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture');
}
function compare(base = 'HEAD') {
  const exit = executeDiffCommand({ cwd, baseRefOrPath: base, json: true, failOnDrift: true });
  const output = vi.mocked(process.stdout.write).mock.calls.at(-1)![0];
  return { ...JSON.parse(String(output)), exit };
}

beforeEach(() => {
  vi.stubEnv('CRXO_RESCAN_BASELINE', '1');
  cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-upgrade-'));
  git('init', '-q');
  fs.mkdirSync(path.join(cwd, '.crxo'));
  write('package.json', { dependencies: { openai: '6.0.0' } });
  write('crxo.config.json', { llmPolicies: { zeroDataRetention: true } });
  // Both revisions have a disclosure file. Only its contents change.
  write(file, {});
  commit();
  historical = runDeterministicAudit({ cwd, commit: 'HEAD' }).manifest;
  historical.metadata.tools.components[0]!.version = '0.3.1';
  historical.crxo.subprocessors[0]!.zeroDataRetentionVerified = true;
  vi.spyOn(process.stdout, 'write').mockReturnValue(true);
  vi.spyOn(process.stderr, 'write').mockReturnValue(true);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  fs.rmSync(cwd, { recursive: true, force: true });
});

describe('legacy manifest comparison', () => {
  it('keeps the saved buyer claim and gate failure by default, even on unchanged code', () => {
    vi.stubEnv('CRXO_RESCAN_BASELINE', undefined);
    write(file, historical);
    commit();
    expect(compare()).toMatchObject({ exit: 1, summary: expect.stringContaining('CRXO_RESCAN_BASELINE=1') });
    expect(process.stderr.write).toHaveBeenCalledWith(expect.stringContaining('Comparing the saved'));
  });

  it('warns about evidence migration without blocking unchanged code or masking later changes', () => {
    write(file, historical);
    commit();
    expect(compare()).toMatchObject({ exit: 0, summary: expect.stringMatching(/Re-scanned.*DSP-04/) });
    expect(process.stderr.write).toHaveBeenCalledWith(expect.stringContaining('refresh the saved report'));
    expect(compare(file)).toMatchObject({ exit: 1, summary: expect.stringContaining('directly') });
    write('crxo.config.json', { llmPolicies: { zeroDataRetention: false } });
    expect(compare()).toMatchObject({ exit: 1, impactedCaiqControls: expect.arrayContaining(['DSP-04']) });
  });

  it.each(['different tree', 'missing commit', 'external evidence', 'inconsistent inventory', 'working copy'])(
    'retains the saved comparison for %s', reason => {
      if (reason === 'different tree') historical.crxo.provenance = { source: 'git-commit', tree: 'f'.repeat(40) };
      if (reason === 'missing commit') historical.crxo.commitSha = 'f'.repeat(40);
      if (reason === 'external evidence') historical.crxo.snykAgentScanIngested = true;
      if (reason === 'inconsistent inventory') historical.crxo.subprocessors[0]!.name = 'Other';
      if (reason === 'working copy') historical.crxo.provenance = { source: 'working-copy' };
      write(file, historical);
      commit();
      expect(compare()).toMatchObject({ exit: 1, summary: expect.stringContaining('directly') });
    },
  );
});
