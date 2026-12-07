import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { executeAuditCommand } from '../commands/audit';
import { guideFirstRun, isGuidedRun } from '../commands/first-run';

afterEach(() => { vi.restoreAllMocks(); });

function menu(answers: string[], scoped = true, apiBaseUrl = 'https://crxo.com') {
  const setup = vi.fn(() => 0);
  const preview = vi.fn(async () => 1);
  const prompt = vi.fn(async (_question: string) => answers.shift() ?? '');
  return { setup, preview, prompt, run: () => guideFirstRun({ scoped, apiBaseUrl, setup, preview }, prompt) };
}

describe('first run', () => {
  it('only prompts on a bare, interactive local invocation', () => {
    expect(isGuidedRun([], true, true, {})).toBe(true);
    for (const flag of ['audit', 'check', '--no-write', '--json', '--sarif', '--scorecard-2027']) {
      expect(isGuidedRun([flag], true, true, {})).toBe(false);
    }
    for (const env of [{ CI: '1' }, { GITHUB_ACTIONS: 'true' }, { TERM: 'dumb' }, { CRXO_INTERACTIVE: '0' }]) {
      expect(isGuidedRun([], true, true, env)).toBe(false);
    }
    expect(isGuidedRun([], undefined, true, {})).toBe(false);
    expect(isGuidedRun([], true, false, {})).toBe(false);
  });

  it('finishes without side effects on empty, unknown, or declined input', async () => {
    for (const answers of [[], [''], ['yes'], ['p'], ['p', 'no'], ['p', 'y']]) {
      const m = menu(answers);
      expect(await m.run()).toBe(0);
      expect(m.preview).not.toHaveBeenCalled();
      expect(m.setup).not.toHaveBeenCalled();
    }
  });

  it('only offers upload with AI evidence and a safe, displayable destination', async () => {
    for (const m of [
      menu(['p', 'yes'], false),
      menu(['p', 'yes'], true, 'https://user:secret@host.invalid'),
      menu(['p', 'yes'], true, 'http://host.invalid'),
      menu(['p', 'yes'], true, 'broken'),
    ]) {
      await m.run();
      expect(m.prompt).toHaveBeenCalledTimes(1);
      expect(m.prompt.mock.calls[0]![0]).not.toContain('[p]');
      expect(m.preview).not.toHaveBeenCalled();
    }
  });

  it('names the destination before upload, asks for consent and returns a preview failure', async () => {
    const m = menu(['P', ' Yes '], true, 'https://custom.example/');
    expect(await m.run()).toBe(1);
    expect(m.prompt.mock.calls[1]![0]).toContain('https://custom.example');
    expect(m.prompt.mock.calls[1]![0]).toContain('Anyone with the preview link');
    expect(m.preview).toHaveBeenCalledTimes(1);
    expect(m.setup).not.toHaveBeenCalled();
  });

  it('only excludes local changes when the user selects the committed revision', async () => {
    const m = menu(['p', 'HEAD']);
    await m.run();
    expect(m.preview).toHaveBeenCalledWith('HEAD');
  });

  it('can set up advisory CI without a preview', async () => {
    const m = menu(['c'], false);
    expect(await m.run()).toBe(0);
    expect(m.setup).toHaveBeenCalledTimes(1);
    expect(m.preview).not.toHaveBeenCalled();
  });

  it('summarizes evidence honestly and retains the full audit exit code and files', () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-first-run-'));
    try {
      const stdout = vi.spyOn(process.stdout, 'write').mockReturnValue(true);
      for (const scoped of [false, true]) {
        fs.writeFileSync(path.join(cwd, 'package.json'), JSON.stringify(scoped ? { dependencies: { openai: '6' } } : {}));
        const audit = (compact: boolean) => executeAuditCommand({ cwd, compact, json: false, writeOutputs: true });
        stdout.mockClear();
        const code = audit(true);
        const output = stdout.mock.calls.flat().join('');
        expect(output).toContain(scoped ? 'OpenAI' : 'Score unavailable');
        expect(output.includes('/100')).toBe(scoped);
        expect(output).not.toContain('CONTROL                 ');
        expect(fs.existsSync(path.join(cwd, 'AI-TRUST.md'))).toBe(true);
        expect(fs.existsSync(path.join(cwd, '.crxo/ai-trust.json'))).toBe(true);
        expect(audit(false)).toBe(code);
      }
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  });
});
