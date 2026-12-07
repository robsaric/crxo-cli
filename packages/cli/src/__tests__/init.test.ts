import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { CLI_VERSION } from '../scanner/bom';
import { runInitFiles } from '../commands/init';

describe('npx @crxo/cli init --ci', () => {
  it('writes .agentignore, crxo.config.json, and enforcing GitHub Actions workflow idempotently', () => {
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
    expect(cfg).not.toHaveProperty('llmPolicies');
    expect(cfg).not.toHaveProperty('dataResidency');
    expect(workflow).toContain('crxo-audit:');
    expect(workflow).toContain(`@crxo/cli@${CLI_VERSION}`);
    expect(workflow).not.toMatch(/@latest|robsaric\/crxo-cli@|pull_request_target|publish --token/);
    expect(workflow).toContain('persist-credentials: false');
    expect(workflow).toMatch(/github\/codeql-action\/upload-sarif@[a-f0-9]{40}/);
    expect(workflow).toContain('security-events: write');
    expect(workflow).toContain('--sarif-out .crxo/crxo.sarif');
    expect(workflow).toContain('github.event.pull_request.base.sha');
    expect(workflow).toContain('--fail-on-drift');
    expect(workflow).toContain('--gate changes');
    expect(workflow).toContain("success() && github.event_name == 'push' && github.ref == 'refs/heads/main'");
    expect(workflow).toContain('[ -n "$CRXO_CI_TOKEN" ]');
    expect(workflow).toContain('crxo publish');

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

  it('adds a read-only advisory job alongside a customized legacy installation', () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-advisory-'));
    try {
      const options = { cwd, ci: true, force: false };
      const legacy = runInitFiles(options);
      for (const file of legacy.writtenFiles) fs.writeFileSync(path.join(cwd, file), 'owner customization');
      const advisory = { ...options, advisory: true };
      const result = runInitFiles(advisory);
      expect(result.writtenFiles).toEqual(['.github/workflows/crxo-review.yml']);
      expect(result.ciWorkflowPath).toBe(result.writtenFiles[0]);
      const workflow = fs.readFileSync(path.join(cwd, result.ciWorkflowPath!), 'utf8');
      expect(workflow).toMatch(/robsaric\/crxo-cli@[a-f0-9]{40}/);
      expect(workflow).toContain('persist-credentials: false');
      expect(workflow).toContain('gate: report');
      expect(workflow).not.toMatch(/secrets|@latest|security-events|publish|pull_request_target/);
      expect(runInitFiles(advisory).writtenFiles).toEqual([]);
      expect(runInitFiles(options).writtenFiles).toEqual([]);
      for (const file of legacy.writtenFiles) {
        expect(fs.readFileSync(path.join(cwd, file), 'utf8')).toBe('owner customization');
      }
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  });

  it('refuses invalid modes and linked workflow directories before writing any files', () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'crxo-invalid-init-'));
    try {
      const options = { cwd, ci: false, advisory: true, force: true };
      expect(() => runInitFiles(options)).toThrow('--ci --advisory');
      fs.symlinkSync(cwd, path.join(cwd, '.github'), 'junction');
      expect(() => runInitFiles({ ...options, ci: true })).toThrow('symbolic link');
      expect(fs.readdirSync(cwd)).toEqual(['.github']);
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  });
});
