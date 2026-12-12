import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach } from 'vitest';
import { runDeterministicAudit } from '../scanner';

/*
 * Shared by the 0.4.4 scanner tests: each scan makes and commits a small Git repository from
 * the given files and audits it. Cases come from the 2026-12-09 run of CLI 0.4.3 over 100
 * public AI repositories and from the 0.4.4 release gate, rewritten with neutral names.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

export function scan(files: Record<string, string>) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-044-'));
  dirs.push(cwd);
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(cwd, name)), { recursive: true });
    fs.writeFileSync(path.join(cwd, name), content);
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'core.autocrlf=false', ...args], { cwd, stdio: 'pipe' });
  git('init', '-q');
  git('add', '-A');
  git('commit', '-qm', 'repro');
  return runDeterministicAudit({ cwd });
}

export const finding = (files: Record<string, string>, ruleId: string) =>
  scan(files).findings.find((f) => f.ruleId === ruleId)!;

export const OPENAI_PKG = JSON.stringify({ name: 'x', dependencies: { openai: '6.0.0' } });
