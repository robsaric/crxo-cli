import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { detectAgentTargets, installCrxoSkills } from '../index';

const dirs: string[] = [];

function makeDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-skill-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  while (dirs.length > 0) {
    const dir = dirs.pop();
    if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('@crxo/skill', () => {
  it('auto-detects Antigravity and Claude Code in repo root and writes provider skills without em dashes', () => {
    const dir = makeDir();
    fs.mkdirSync(path.join(dir, '.agents'), { recursive: true });
    fs.mkdirSync(path.join(dir, '.claude'), { recursive: true });

    expect(detectAgentTargets(dir, { includeHome: false })).toEqual(['antigravity', 'claude']);

    const res = installCrxoSkills({
      cwd: dir,
      includeGuardrails: true,
      includeHomeDetection: false,
    });
    expect(res.installedTargets).toEqual(['antigravity', 'claude']);
    const agySkill = fs.readFileSync(path.join(dir, '.agents/skills/crxo/SKILL.md'), 'utf8');
    expect(agySkill).not.toMatch(/[\u2013\u2014]/);
    expect(agySkill).toContain('/crxo audit');
  });

  it('auto-detects installed agents from user home directory when enabled', () => {
    const repoDir = makeDir();
    const fakeHome = makeDir();
    fs.mkdirSync(path.join(fakeHome, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.codex'), { recursive: true });

    expect(detectAgentTargets(repoDir, { includeHome: true, homeDir: fakeHome })).toEqual([
      'cursor',
      'codex',
    ]);
  });
});
