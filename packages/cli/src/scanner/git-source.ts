import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { FullCommitSchema } from '@crxo/schema';

function git(cwd: string, args: string[], input?: string) {
  return execFileSync('git', ['--no-replace-objects', ...args], {
    cwd, input, maxBuffer: 64 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' },
  });
}

export function hasCleanCommit(cwd: string): boolean {
  try {
    git(cwd, ['rev-parse', '--verify', 'HEAD^{commit}']);
    if (git(cwd, ['rev-parse', '--show-prefix']).toString().trim()) return false;
    if (git(cwd, ['rev-parse', '--is-bare-repository']).toString().trim() === 'true') return true;
    return git(cwd, ['status', '--porcelain=v1', '--untracked-files=normal']).length === 0;
  } catch {
    return false;
  }
}

export function resolveCommit(cwd: string, ref: string) {
  if (ref !== 'HEAD') FullCommitSchema.parse(ref);
  if (git(cwd, ['rev-parse', '--show-prefix']).toString().trim()) {
    throw new Error('Select the repository root to scan a commit.');
  }
  const commit = FullCommitSchema.parse(git(cwd, ['rev-parse', '--verify', ref + '^{commit}']).toString().trim());
  if (ref !== 'HEAD' && ref !== commit) throw new Error('Expected a commit object.');
  const tree = FullCommitSchema.parse(git(cwd, ['rev-parse', '--verify', commit + '^{tree}']).toString().trim());
  return { commit, tree };
}

export function readCommittedReport(cwd: string, commit: string, file: string) {
  const relative = path.relative(cwd, path.resolve(file)).split(path.sep).join('/');
  if (relative.startsWith('../') || path.isAbsolute(relative)) throw new Error('External report must be committed in the scanned repository.');
  try {
    return git(cwd, ['cat-file', 'blob', commit + ':' + relative]).toString('utf8');
  } catch {
    throw new Error('External report is missing from the pinned Git commit.');
  }
}

export interface FilePlan {
  maxBytes: number;
  consume: (text: string, size: number) => void;
}

// Only regular blobs from the pinned tree can enter a commit scan. File paths never
// become checkout paths. Symlinks, submodule contents and local filters are excluded.
export function visitCommitFiles(
  cwd: string, tree: string, ignored: Set<string>, prepare: (relPath: string) => FilePlan,
) {
  const records = new TextDecoder('utf-8', { fatal: true })
    .decode(git(cwd, ['ls-tree', '-rlz', '--full-tree', tree])).split('\0');
  type Entry = { oid: string; size: number; plan: FilePlan };
  let batch: Entry[] = [];
  let bytes = 0;
  function flush() {
    const wanted = [...new Set(batch.map(e => e.oid))];
    const content = new Map<string, string>();
    if (wanted.length) {
      const raw = git(cwd, ['cat-file', '--batch'], wanted.join('\n') + '\n');
      let pos = 0;
      for (const oid of wanted) {
        const end = raw.indexOf(10, pos);
        const [actual, type, size] = raw.toString('ascii', pos, end).split(' ');
        const next = end + 1 + Number(size);
        if (end < pos || actual !== oid || type !== 'blob' || !/^\d+$/.test(size ?? '') || raw[next] !== 10) {
          throw new Error('Incomplete Git blob batch. The scan was stopped.');
        }
        const blob = raw.subarray(end + 1, next);
        const hash = createHash('sha1').update('blob ' + blob.length + '\0').update(blob).digest('hex');
        if (hash !== oid) throw new Error('Git blob digest mismatch.');
        content.set(oid, blob.toString('utf8'));
        pos = next + 1;
      }
      if (pos !== raw.length) throw new Error('Unexpected Git blob batch response.');
    }
    for (const e of batch) {
      e.plan.consume(content.get(e.oid)!, e.size);
    }
    bytes = 0;
    batch = [];
  }
  for (const record of records) {
    if (!record) continue;
    const match = /^(\d+) (\w+) ([0-9a-f]+) +(-|\d+)\t([\s\S]+)$/.exec(record);
    if (!match) throw new Error('Unrecognized Git tree entry.');
    const [, mode, , oid, rawSize, file] = match;
    if (!file || !oid || !/^100(644|755)$/.test(mode!)) continue;
    const parts = file.split('/');
    if (parts.length > 9 || parts.slice(0, -1).some((dir) => ignored.has(dir))) continue;
    const size = Number(rawSize);
    const plan = prepare(file);
    if (!plan.maxBytes || size > plan.maxBytes) continue;
    if (bytes + size > 4 * 1024 * 1024 || batch.length === 256) flush();
    batch.push({ oid, size, plan });
    bytes += size;
  }
  flush();
}
