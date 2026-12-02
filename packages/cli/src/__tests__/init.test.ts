import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runInitFiles } from '../commands/init';

describe('npx @crxo/cli init --ci', () => {
  it('writes .agentignore, crxo.config.json, and GitHub Actions SARIF workflow idempotently', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-init-ci-'));
    fs.writeFileSync(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: '@acme/agent-platform' }),
      'utf8',
    );

    const first = runInitFiles({ cwd: tmp, ci: true, force: false });
    expect(first.writtenFiles).toEqual([
      '.agentignore',
      'crxo.config.json',
      '.github/workflows/crxo-ai-trust.yml',
    ]);
    expect(first.skippedFiles).toEqual([]);
    expect(first.ciWorkflowPath).toBe('.github/workflows/crxo-ai-trust.yml');

    const cfg = JSON.parse(fs.readFileSync(path.join(tmp, 'crxo.config.json'), 'utf8')) as {
      organizationName: string;
      projectSlug: string;
    };
    expect(cfg.organizationName).toBe('Agent Platform');
    expect(cfg.projectSlug).toBe('agent-platform');

    const workflow = fs.readFileSync(
      path.join(tmp, '.github', 'workflows', 'crxo-ai-trust.yml'),
      'utf8',
    );
    expect(workflow).toContain('@crxo/cli@latest audit --sarif-out .crxo/crxo.sarif');
    expect(workflow).toContain('github/codeql-action/upload-sarif@v3');

    // Second run without --force skips existing files cleanly
    const second = runInitFiles({ cwd: tmp, ci: true, force: false });
    expect(second.writtenFiles).toEqual([]);
    expect(second.skippedFiles).toEqual([
      '.agentignore',
      'crxo.config.json',
      '.github/workflows/crxo-ai-trust.yml',
    ]);

    // With --force overwrites cleanly
    const forced = runInitFiles({ cwd: tmp, ci: true, force: true });
    expect(forced.writtenFiles).toHaveLength(3);

    fs.rmSync(tmp, { recursive: true, force: true });
  });
});
