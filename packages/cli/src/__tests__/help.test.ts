import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

const dirs: string[] = [];
const argv = process.argv;
afterEach(() => {
  process.argv = argv;
  process.exitCode = undefined;
  vi.restoreAllMocks();
  vi.resetModules();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('--help after a command', () => {
  it.each([['audit', '--help'], ['audit', '-h'], ['check', '--help']])(
    '%s %s prints the usage and runs no scan',
    async (command, flag) => {
      const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-help-'));
      dirs.push(cwd);
      fs.writeFileSync(path.join(cwd, 'package.json'), JSON.stringify({ name: 'x', dependencies: { openai: '6.0.0' } }));
      const out: string[] = [];
      vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
        out.push(String(chunk));
        return true;
      });
      vi.spyOn(process, 'exit').mockImplementation((() => undefined) as never);
      process.argv = ['node', 'crxo', command, flag, '--cwd', cwd];

      await import('../index');
      await vi.waitFor(() => expect(out.join('')).toContain('Usage:'));
      // The usage states no run time: none was measured on this version (decision 19).
      expect(out.join('')).not.toMatch(/\b\d+(?:\.\d+)?\s*(?:s|secs?|seconds)\b/);

      expect(fs.existsSync(path.join(cwd, 'AI-TRUST.md'))).toBe(false);
      expect(fs.existsSync(path.join(cwd, '.crxo', 'ai-trust.json'))).toBe(false);
      expect(process.exitCode ?? 0).toBe(0);
    },
  );
});
