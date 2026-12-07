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

/** The working files that replace or add to a tree's files in a working-copy scan. */
export interface WorkingOverlay {
  /** Paths that differ from the tree or are untracked. These are never read from the tree. */
  files: string[];
  isFile: (file: string) => boolean;
  read: (file: string, maxBytes: number) => { text: string; size: number } | undefined;
}

/**
 * What a working copy changes against HEAD, as seen from `cwd`. `tree` is HEAD's
 * tree for that folder. `files` are the paths to read from disk: tracked files
 * that differ from HEAD and untracked files Git does not ignore. Every other
 * file matches its blob in `tree`, so it never has to be opened.
 * Undefined when there is no commit yet or Git cannot answer.
 */
export function workingChanges(cwd: string): { tree: string; files: string[] } | undefined {
  try {
    const prefix = git(cwd, ['rev-parse', '--show-prefix']).toString().trim().replace(/\/$/, '');
    const tree = FullCommitSchema.parse(git(cwd, ['rev-parse', '--verify', 'HEAD:' + prefix]).toString().trim());
    const list = (args: string[]) => git(cwd, args).toString('utf8').split('\0').filter(Boolean);
    return {
      tree,
      files: [...new Set([
        ...list(['diff', '--name-only', '-z', '--no-renames', '--relative', 'HEAD']),
        ...list(['ls-files', '-z', '--others', '--exclude-standard']),
      ])],
    };
  } catch {
    return undefined;
  }
}

// Only regular blobs from the pinned tree can enter a commit scan. File paths never
// become checkout paths. Symlinks, submodule contents and local filters are excluded.
// A working-copy scan passes an overlay: the files that differ from the tree are read
// from disk, in the same path order, and everything else still comes from the tree.
export function visitCommitFiles(
  cwd: string, tree: string, ignored: Set<string>, prepare: (relPath: string) => FilePlan,
  overlay?: WorkingOverlay,
) {
  const records = new TextDecoder('utf-8', { fatal: true })
    .decode(git(cwd, ['ls-tree', '-rlz', '--full-tree', tree])).split('\0');
  const fromDisk = new Set(overlay?.files);
  let items: Array<{ file: string; oid?: string; size: number }> = [];
  for (const record of records) {
    if (!record) continue;
    const match = /^(\d+) (\w+) ([0-9a-f]+) +(-|\d+)\t([\s\S]+)$/.exec(record);
    if (!match) throw new Error('Unrecognized Git tree entry.');
    const [, mode, , oid, rawSize, file] = match;
    if (!file || !oid || !/^100(644|755)$/.test(mode!) || fromDisk.has(file)) continue;
    items.push({ file, oid, size: Number(rawSize) });
  }
  if (overlay) {
    // Git lists a tree in byte order of the full path. Keep that order with the working files added.
    const keyed = [...items, ...[...fromDisk].map(file => ({ file, size: 0 }))]
      .map(item => ({ item, key: Buffer.from(item.file, 'utf8') }));
    items = keyed.sort((a, b) => Buffer.compare(a.key, b.key)).map(k => k.item);
  }
  type Entry = { oid?: string; text?: string; size: number; plan: FilePlan };
  let batch: Entry[] = [];
  let bytes = 0;
  function flush() {
    const wanted = [...new Set(batch.flatMap(e => e.oid ? [e.oid] : []))];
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
      e.plan.consume(e.text ?? content.get(e.oid!)!, e.size);
    }
    bytes = 0;
    batch = [];
  }
  function queue(entry: Entry) {
    if (bytes + entry.size > 4 * 1024 * 1024 || batch.length === 256) flush();
    batch.push(entry);
    bytes += entry.size;
  }
  for (const { file, oid, size } of items) {
    const parts = file.split('/');
    if (parts.length > 9 || parts.slice(0, -1).some((dir) => ignored.has(dir))) continue;
    if (!oid) {
      // Listed by Git but deleted locally, or not a regular file: a link can point outside the repository.
      if (!overlay!.isFile(file)) continue;
      const plan = prepare(file);
      const working = plan.maxBytes ? overlay!.read(file, plan.maxBytes) : undefined;
      if (working) queue({ text: working.text, size: working.size, plan });
      continue;
    }
    const plan = prepare(file);
    if (!plan.maxBytes || size > plan.maxBytes) continue;
    queue({ oid, size, plan });
  }
  flush();
}
