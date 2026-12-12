import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { it, expect } from 'vitest';
import { review } from '../commands/review';

it('compares committed trees, keeps sensitive labels out of summaries and distinguishes missing evidence', () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'release-'));
  const git = (...args: string[]) => execFileSync('git', args, {cwd, encoding:'utf8'}).trim();
  function commit() {
    git('add', '.');
    git('-c','user.email=test@example.invalid','-c','user.name=test','commit','--allow-empty','-qm','fixture');
    return git('rev-parse','HEAD');
  }
  try {
    git('init','-q');
    const empty = commit();
    expect(review(cwd,'none','report').outputs.status).toBe('insufficient');
    expect(review(cwd,'none','blockers').stop).toBe(true);
    fs.writeFileSync(path.join(cwd,'package.json'), JSON.stringify({dependencies:{openai:'6.0.0'}}));
    fs.writeFileSync(path.join(cwd,'.gitignore'),'.env\n.env.*\n!.env.example\n');
    const a = commit();
    expect(review(cwd,'none','report').outputs.changes).toBe('unknown');
    expect(review(cwd,'none','new-blockers').stop).toBe(true);
    expect(review(cwd,a,'changes').stop).toBe(false);
    fs.unlinkSync(path.join(cwd,'.gitignore'));
    fs.writeFileSync(path.join(cwd,'.mcp.json'), JSON.stringify({mcpServers:{privateLabel:{command:'npx',args:['demo@latest']}}}));
    const b = commit();
    fs.writeFileSync(path.join(cwd,'.mcp.json'),'{}');
    const result = review(cwd,a,'report',b);
    expect(result.stop).toBe(false);
    expect(result.outputs.status).toBe('review');
    expect(result.outputs.new_blockers).toBeGreaterThan(0);
    expect(result.summary).toContain('agent');
    expect(result.summary).not.toContain('privateLabel');
    expect(review(cwd,a,'changes').stop).toBe(true);
    expect(review(cwd,a,'new-blockers').stop).toBe(true);
    expect(review(cwd,b,'new-blockers').stop).toBe(false);
    expect(review(cwd,b,'blockers').stop).toBe(true);
    expect(() => review(cwd,a,'report',empty)).toThrow();
    expect(() => review(cwd,'missing','report')).toThrow();
    expect(() => review(cwd,a,'typo')).toThrow();
  } finally { fs.rmSync(cwd,{recursive:true,force:true}); }
}, 15_000);
