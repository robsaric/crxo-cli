import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CRXO_CLI_VERSION,
  detectAgentTargets,
  installCrxoSkills,
  renderSkillMarkdown,
} from '../index';

const PACKAGE = path.resolve(__dirname, '..', '..');
const PACKAGES = path.resolve(PACKAGE, '..');
// A Windows checkout with core.autocrlf turns LF into CRLF; compare text, not line endings.
const read = (file: string) =>
  fs.readFileSync(path.join(PACKAGE, file), 'utf8').replace(/\r\n/g, '\n');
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

  it('installs the Codex skill where Codex reads skills', () => {
    // OpenAI, "Build skills" (learn.chatgpt.com/docs/build-skills, read 2026-12-09):
    // "For repositories, Codex scans .agents/skills in every directory from your
    // current working directory up to the repository root." It names no .codex/skills.
    const dir = makeDir();
    const res = installCrxoSkills({
      cwd: dir,
      targets: ['codex'],
      includeGuardrails: false,
      includeHomeDetection: false,
    });
    expect(res.writtenFiles).toEqual(['.agents/skills/crxo/SKILL.md']);
    expect(fs.existsSync(path.join(dir, '.codex'))).toBe(false);
  });

  it('writes a file two agents share once', () => {
    const dir = makeDir();
    const res = installCrxoSkills({
      cwd: dir,
      all: true,
      includeGuardrails: false,
      includeHomeDetection: false,
    });
    expect(res.installedTargets).toEqual(['antigravity', 'claude', 'cursor', 'codex']);
    expect(res.writtenFiles).toEqual([
      '.agents/skills/crxo/SKILL.md',
      '.claude/skills/crxo/SKILL.md',
      '.cursor/rules/crxo.mdc',
    ]);
  });
});

describe('the published skill', () => {
  const published = read('SKILL.md');
  const cliVersion = JSON.parse(
    fs.readFileSync(path.join(PACKAGES, 'cli', 'package.json'), 'utf8'),
  ).version as string;

  it('is the text the installer writes for every agent', () => {
    expect(published).toBe(renderSkillMarkdown());
    const dir = makeDir();
    installCrxoSkills({ cwd: dir, all: true, includeGuardrails: false, includeHomeDetection: false });
    for (const file of ['.agents/skills/crxo/SKILL.md', '.claude/skills/crxo/SKILL.md']) {
      expect(fs.readFileSync(path.join(dir, file), 'utf8')).toBe(published);
    }
    const body = published.slice(published.indexOf('\n---\n') + 5);
    expect(fs.readFileSync(path.join(dir, '.cursor/rules/crxo.mdc'), 'utf8').endsWith(body)).toBe(
      true,
    );
  });

  it('pins every CLI command to the version the CLI package ships', () => {
    // At a release, the version bump moves this pin too; this test fails until it does.
    expect(CRXO_CLI_VERSION).toBe(cliVersion);
    const pins = [...published.matchAll(/npx @crxo\/cli(@[0-9A-Za-z.-]+)?/g)].map((m) => m[1]);
    expect(pins.length).toBeGreaterThan(3);
    expect(pins.filter((pin) => pin !== `@${cliVersion}`)).toEqual([]);
  });

  it('names every check the CLI runs', () => {
    const catalog = fs.readFileSync(path.join(PACKAGES, 'schema', 'src', 'rules-catalog.ts'), 'utf8');
    const count = new Set(catalog.match(/ruleId: 'CRXO-\d{3}'/g)).size;
    expect(count).toBe(26);
    expect(published).toContain(
      `${count} deterministic checks (CRXO-001 to CRXO-${String(count).padStart(3, '0')})`,
    );
    expect(published).not.toMatch(/CRXO-020\b|\.\.CRXO/);
  });

  it('is MIT licensed', () => {
    expect(JSON.parse(read('package.json')).license).toBe('MIT');
    expect(read('README.md')).not.toMatch(/apache/i);
    expect(read('README.md')).toMatch(/\bMIT\b/);
  });

  it('offers no free questionnaire rows', () => {
    for (const text of [published, read('README.md')]) {
      expect(text).not.toMatch(/15-row|15 rows|questionnaire preview/i);
    }
  });

  it('states one speed, the measured one', () => {
    // Cold npx, empty npm cache, download included, 2026-12-09: slowest of six runs
    // on Windows and WSL Ubuntu was 15.8 s, rounded up to 16.
    const claims = published.match(/(?:<\s?|~|under |in )?\d+(?:\s|-)?(?:seconds?|s)\b/gi) ?? [];
    expect(claims).toEqual(['in 16 seconds']);
  });
});
