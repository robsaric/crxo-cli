import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  isRegularFile, MissingGitObjectError, uncomparedFiles, visitCommitFiles, workingChanges, type FilePlan,
} from './git-source';
import type { CrxoProjectConfig, RepoTextFile, ScannedRepoContext } from './types';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  'dist',
  'build',
  'out',
  'target',
  '.turbo',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.pnpm-store',
  '.vercel',
  '.cache',
  '.trigger',
  '.playwright-mcp',
  'playwright-report',
  'test-results',
  '.ds-sync',
  '.design-sync',
  'ds-bundle',
  'artifacts',
  '.worktrees',
  '.svelte-kit',
  '.nuxt',
  '.output',
  '.astro',
  'storybook-static',
  'cypress',
  'dbt_packages',
  'site-packages',
  'logs',
  '__mocks__',
  'backups',
  'tmp',
  '.tmp',
  'vendor',
]);

const MAX_TEXT_FILE_BYTES = 512 * 1024;
const MAX_SOURCE_FILE_BYTES = 192 * 1024;
const LOCKFILE_NAMES = new Set([
  'pnpm-lock.yaml',
  'package-lock.json',
  'yarn.lock',
  'uv.lock',
  'poetry.lock',
  'Pipfile.lock',
  'requirements.lock',
  'pylock.toml',
  'Cargo.lock',
  'bun.lock',
  'bun.lockb',
]);

function toPosix(filePath: string): string {
  return filePath.split(path.sep).join('/');
}

function readWorkingText(fullPath: string, maxBytes: number): { text: string; size: number } | undefined {
  try {
    const stat = fs.statSync(fullPath);
    if (stat.isFile() && stat.size <= maxBytes) return { text: fs.readFileSync(fullPath, 'utf8'), size: stat.size };
  } catch {
    // Working-copy drafts tolerate unreadable files.
  }
  return undefined;
}

function readWorkingFile(fullPath: string, plan: FilePlan) {
  const working = readWorkingText(fullPath, plan.maxBytes);
  if (working) plan.consume(working.text, working.size);
}

function runGit(cwd: string, args: string[]): string | undefined {
  try {
    const out = execFileSync('git', args, {
      cwd,
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 1500,
    })
      .toString('utf8')
      .trim();
    return out.length > 0 ? out : undefined;
  } catch {
    return undefined;
  }
}

/** Tracked files plus untracked files Git does not ignore. Undefined outside a repository. */
function listWorkingFiles(cwd: string): string[] | undefined {
  try {
    const out = execFileSync(
      'git',
      ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
      { cwd, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024, timeout: 20_000 },
    );
    return [...new Set(out.toString('utf8').split('\0').filter(Boolean))];
  } catch {
    return undefined;
  }
}

function sanitizeGitRemote(remote: string | undefined): string | undefined {
  if (!remote) return undefined;
  const ssh = /^git@([\w.-]+):([\w./-]+)$/.exec(remote);
  let identifier: string;
  if (ssh) identifier = ssh[1] + '/' + ssh[2];
  else {
    try {
      const url = new URL(remote);
      if (!['https:', 'ssh:', 'http:'].includes(url.protocol)) return undefined;
      identifier = url.host + url.pathname;
    } catch { return undefined; }
  }
  return /^[\w.-]+(?::\d+)?\/[\w./-]+$/.test(identifier) ? identifier.replace(/\.git$/i, '') : undefined;
}

export function slugifyProject(name: string): string {
  const normalized = name
    .toLowerCase()
    .replace(/^@[^/]+\//, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  return normalized.length >= 2 ? normalized : 'ai-project';
}

/**
 * crxo.config.json as the scanner reads it. A field of the wrong type is dropped, so a
 * hand-edited config cannot stop the audit (a number as projectSlug used to end it with
 * "toLowerCase is not a function"). Fields of the documented type are kept as they are.
 */
export function readCrxoConfig(raw: unknown): CrxoProjectConfig | undefined {
  const obj = (v: unknown): Record<string, unknown> | undefined =>
    v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
  const c = obj(raw);
  if (!c) return undefined;
  const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);
  const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
  const bool = (v: unknown): boolean | undefined => (typeof v === 'boolean' ? v : undefined);
  const defined = <T extends object>(o: T): T | undefined => {
    for (const k of Object.keys(o) as Array<keyof T>) if (o[k] === undefined) delete o[k];
    return Object.keys(o).length > 0 ? o : undefined;
  };
  const config: CrxoProjectConfig = { organizationName: str(c.organizationName), projectSlug: str(c.projectSlug) };
  const residency = obj(c.dataResidency);
  if (residency) config.dataResidency = defined({ primaryRegion: str(residency.primaryRegion), aiInferenceRegion: str(residency.aiInferenceRegion) });
  const policies = obj(c.llmPolicies);
  if (policies) {
    config.llmPolicies = defined({
      zeroDataRetention: bool(policies.zeroDataRetention),
      trainingOptOut: bool(policies.trainingOptOut),
      commercialApiOnly: bool(policies.commercialApiOnly),
      promptLoggingRedacted: bool(policies.promptLoggingRedacted),
    });
  }
  const disposal = obj(c.dataDisposal);
  if (disposal) {
    config.dataDisposal = defined({
      ephemeralPreviewTtlHours: num(disposal.ephemeralPreviewTtlHours),
      customerDeletionSlaDays: num(disposal.customerDeletionSlaDays),
      cascadeDeleteEnabled: bool(disposal.cascadeDeleteEnabled),
    });
  }
  if (Array.isArray(c.subprocessorDisclosures)) {
    config.subprocessorDisclosures = c.subprocessorDisclosures.flatMap((entry) => {
      const d = obj(entry);
      const name = str(d?.name);
      if (!d || !name) return [];
      const category = str(d.category) as NonNullable<CrxoProjectConfig['subprocessorDisclosures']>[number]['category'];
      return [defined({ name, category, declaredRegion: str(d.declaredRegion), zeroDataRetentionVerified: bool(d.zeroDataRetentionVerified), trainingOptOutVerified: bool(d.trainingOptOutVerified) })!];
    });
  }
  if (Array.isArray(c.mcpAllowlist)) config.mcpAllowlist = c.mcpAllowlist.filter((e): e is string => typeof e === 'string');
  const killSwitch = obj(c.agentKillSwitch);
  const flagOrEnv = str(killSwitch?.flagOrEnv);
  if (killSwitch && flagOrEnv) config.agentKillSwitch = defined({ flagOrEnv, playbookPath: str(killSwitch.playbookPath) });
  const governance = obj(c.governance2027);
  if (governance) {
    const rows: NonNullable<CrxoProjectConfig['governance2027']> = {};
    for (const [id, value] of Object.entries(governance)) {
      const row = obj(value);
      if (row && (row.score === 0 || row.score === 1 || row.score === 2)) rows[id] = { score: row.score, evidenceNote: str(row.evidenceNote) ?? '' };
    }
    config.governance2027 = rows;
  }
  return defined(config) ?? {};
}

export function collectRepoContext(rootDir: string, snapshot?: { commit: string; tree: string }): ScannedRepoContext {
  if (snapshot) return collect(rootDir, snapshot, false);
  try {
    return collect(rootDir, undefined, true);
  } catch {
    // Git could not serve an unchanged file (a partial clone, a damaged object). Read the disk instead.
    // That read stops if a sparse checkout left a needed file off the disk too.
    return collect(rootDir, undefined, false);
  }
}

function collect(
  rootDir: string, snapshot: { commit: string; tree: string } | undefined, unchangedFromGit: boolean,
): ScannedRepoContext {
  const absRoot = path.resolve(rootDir);
  const allRelPaths: string[] = [];

  const packageJsonFiles: Array<{ relPath: string; parsed: Record<string, unknown> }> = [];
  const pythonDepFiles: RepoTextFile[] = [];
  const rustDepFiles: RepoTextFile[] = [];
  const sourceFiles: RepoTextFile[] = [];
  const mcpConfigFiles: RepoTextFile[] = [];
  const agentConfigFiles: RepoTextFile[] = [];
  const agentSkillFiles: RepoTextFile[] = [];
  const sqlMigrationFiles: RepoTextFile[] = [];
  const schemaFiles: RepoTextFile[] = [];
  const webhookRouteFiles: RepoTextFile[] = [];
  const apiRouteFiles: RepoTextFile[] = [];
  const iacAndRegionFiles: RepoTextFile[] = [];
  const envExampleFiles: RepoTextFile[] = [];
  const agentIgnoreFiles: RepoTextFile[] = [];
  const lockfiles: string[] = [];
  const wellKnownFiles: string[] = [];
  let gitignoreFile: RepoTextFile | undefined;
  let crxoConfig: CrxoProjectConfig | undefined;

  function walk(dir: string, depth: number): void {
    if (depth > 8) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relPath = toPosix(path.relative(absRoot, fullPath));

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        walk(fullPath, depth + 1);
        continue;
      }

      if (!entry.isFile()) continue;
      const plan = prepare(relPath);
      if (plan.maxBytes) readWorkingFile(fullPath, plan);
    }
  }

  function prepare(relPath: string): FilePlan {
    const readers: Array<{ limit: number; consume: (content: string) => void }> = [];
    const onText = (consume: (content: string) => void, limit = MAX_TEXT_FILE_BYTES) => readers.push({ limit, consume });
    allRelPaths.push(relPath);
    const base = path.posix.basename(relPath);
    const lowerRel = relPath.toLowerCase();

    if (LOCKFILE_NAMES.has(base)) {
      lockfiles.push(relPath);
    }

    if (relPath === '.gitignore') {
      onText(content => { gitignoreFile = { relPath, content }; });
    }

    if (base === '.agentignore' || base === '.claudeignore' || base === '.cursorignore') {
      onText(content => { agentIgnoreFiles.push({ relPath, content }); });
    }

    if (base === '.env.example' || base === '.env.sample' || base === '.env.template') {
      onText(content => {
        envExampleFiles.push({ relPath, content });
        iacAndRegionFiles.push({ relPath, content });
      });
    }

    if (relPath === 'crxo.config.json') {
      onText(content => {
        try {
          crxoConfig = readCrxoConfig(JSON.parse(content));
        } catch {
          // Malformed config handled gracefully
        }
      });
    }

    if (base === 'package.json') {
      onText(content => {
        try {
          const parsed = JSON.parse(content) as Record<string, unknown>;
          packageJsonFiles.push({ relPath, parsed });
        } catch {
          // Ignore invalid package.json
        }
      });
    }

    if (
      base === 'pyproject.toml' ||
      /^requirements.*\.txt$/i.test(base)
    ) {
      onText(content => { pythonDepFiles.push({ relPath, content }); });
    }

    if (base === 'Cargo.toml') {
      onText(content => { rustDepFiles.push({ relPath, content }); });
    }

    const isMcpConfig =
      base === '.mcp.json' ||
      base === 'mcp.json' ||
      base === 'claude_desktop_config.json' ||
      lowerRel.endsWith('.cursor/mcp.json') ||
      lowerRel.endsWith('.zed/settings.json') ||
      lowerRel.endsWith('.claude/settings.json') ||
      lowerRel.endsWith('.claude/settings.local.json');

    if (isMcpConfig) {
      onText(content => {
        mcpConfigFiles.push({ relPath, content });
        agentConfigFiles.push({ relPath, content });
      });
    } else if (
      (lowerRel.startsWith('.agents/') ||
        lowerRel.startsWith('.claude/') ||
        lowerRel.startsWith('.cursor/') ||
        lowerRel.startsWith('.zed/') ||
        lowerRel.startsWith('.codex/')) &&
      /\.(json|ya?ml|toml)$/i.test(base)
    ) {
      onText(content => { agentConfigFiles.push({ relPath, content }); });
    }

    const isAgentSkillDoc =
      base === 'CLAUDE.md' ||
      base === 'AGENTS.md' ||
      base === 'SKILL.md' ||
      base === 'skill.md' ||
      ((lowerRel.startsWith('.claude/skills/') ||
        lowerRel.startsWith('.agents/skills/') ||
        lowerRel.startsWith('.codex/skills/') ||
        lowerRel.startsWith('.cursor/rules/') ||
        lowerRel.startsWith('skills/')) &&
        /\.(md|mdc|txt)$/i.test(base));

    if (isAgentSkillDoc) {
      onText(content => { agentSkillFiles.push({ relPath, content }); });
    }

    if (
      !lowerRel.startsWith('.claude/') &&
      !lowerRel.startsWith('.agents/') &&
      !lowerRel.startsWith('.cursor/') &&
      ((lowerRel.endsWith('.sql') && lowerRel.includes('migration')) ||
        ((lowerRel.includes('alembic/versions/') || lowerRel.includes('migrations/versions/')) &&
          lowerRel.endsWith('.py')))
    ) {
      onText(content => { sqlMigrationFiles.push({ relPath, content }); });
    }

    if (
      base === 'schema.prisma' ||
      /drizzle.*schema.*\.ts$/i.test(base) ||
      lowerRel.endsWith('db/schema.ts') ||
      base === 'models.py' ||
      lowerRel.endsWith('/models.py') ||
      (lowerRel.includes('/models/') && lowerRel.endsWith('.py')) ||
      ((lowerRel.includes('/entities/') || lowerRel.includes('/entity/')) &&
        lowerRel.endsWith('.rs'))
    ) {
      onText(content => { schemaFiles.push({ relPath, content }); });
    }

    if (
      base === 'config.toml' ||
      base === 'vercel.json' ||
      base === 'fly.toml' ||
      base === 'render.yaml' ||
      base.endsWith('.tf')
    ) {
      onText(content => { iacAndRegionFiles.push({ relPath, content }); });
    }

    if (
      lowerRel.includes('.well-known/security.txt') ||
      lowerRel.includes('.well-known/ai-trust.json') ||
      lowerRel === '.crxo/ai-trust.json' ||
      lowerRel.endsWith('/ai-trust.json/route.ts')
    ) {
      wellKnownFiles.push(relPath);
    }

    if (
      /\.(ts|tsx|js|jsx|mjs|py|rs)$/i.test(base) &&
      !lowerRel.endsWith('.d.ts') &&
      !lowerRel.endsWith('.min.js') &&
      !lowerRel.endsWith('.bundle.js') &&
      !/\.(test|spec|stories)\.(ts|tsx|js|jsx|mjs)$/i.test(base) &&
      !lowerRel.startsWith('docs/') &&
      !lowerRel.startsWith('planning/')
    ) {
      onText(content => {
        sourceFiles.push({ relPath, content });
        if (/\/api\/.*\/route\.(ts|js)$/i.test(lowerRel)) {
          apiRouteFiles.push({ relPath, content });
          if (lowerRel.includes('/webhooks/')) {
            webhookRouteFiles.push({ relPath, content });
          }
        } else if (
          lowerRel.endsWith('.py') &&
          !lowerRel.includes('test') &&
          /@(?:app|router|bp)\.(?:post|get|put|patch|delete)\s*\(/.test(content)
        ) {
          apiRouteFiles.push({ relPath, content });
          if (lowerRel.includes('webhook')) {
            webhookRouteFiles.push({ relPath, content });
          }
        } else if (
          lowerRel.endsWith('.rs') &&
          !lowerRel.includes('test') &&
          (/(?:Router::new|\.route\s*\()/.test(content) ||
            /#\[(?:post|get|put|patch|delete)\s*\(/.test(content))
        ) {
          apiRouteFiles.push({ relPath, content });
          if (lowerRel.includes('webhook')) {
            webhookRouteFiles.push({ relPath, content });
          }
        } else if (/webhook.*\.(ts|py|rs)$/i.test(lowerRel) && !lowerRel.includes('test')) {
          if (
            lowerRel.includes('/api/') ||
            lowerRel.includes('/routes/') ||
            lowerRel.includes('/routers/') ||
            lowerRel.includes('/handlers/')
          ) {
            webhookRouteFiles.push({ relPath, content });
          }
        }
      }, MAX_SOURCE_FILE_BYTES);
    }
    return {
      maxBytes: Math.max(0, ...readers.map(r => r.limit)),
      consume(text, size) {
        for (const reader of readers) {
          if (size <= reader.limit) reader.consume(text);
        }
      },
    };
  }

  // A working copy is scanned through Git: tracked files plus untracked files
  // Git does not ignore. Folders Git ignores (build output, datasets,
  // virtualenvs) are never opened. Files that match HEAD are read from Git's
  // packed objects in one pass, and only the files that differ are opened.
  // Opening every file is what makes a first run slow: measured at 9 to 12 ms a
  // file on a cold Windows disk. Outside a Git repository, walk the folder.
  function scanListed(files: string[]): void {
    let keptByGit: Set<string> | undefined;
    for (const relPath of files) {
      const parts = relPath.split('/');
      if (parts.length > 9 || parts.slice(0, -1).some((dir) => IGNORED_DIRS.has(dir))) continue;
      const fullPath = path.join(absRoot, relPath);
      // Regular files only: a link can point outside the repository.
      if (!isRegularFile(fullPath)) {
        // A file a sparse checkout left out lives only in Git, and the disk is read when Git
        // could not serve the tree. With the file in neither place the scan would be partial.
        keptByGit ??= uncompared();
        if (keptByGit.has(relPath) && prepare(relPath).maxBytes) throw new MissingGitObjectError();
        continue;
      }
      const plan = prepare(relPath);
      if (plan.maxBytes) readWorkingFile(fullPath, plan);
    }
  }

  function uncompared(): Set<string> {
    try {
      return new Set(uncomparedFiles(absRoot));
    } catch {
      return new Set();
    }
  }

  const changes = !snapshot && unchangedFromGit ? workingChanges(absRoot) : undefined;
  if (snapshot) {
    visitCommitFiles(absRoot, snapshot.tree, IGNORED_DIRS, prepare);
  } else if (changes) {
    visitCommitFiles(absRoot, changes.tree, IGNORED_DIRS, prepare, {
      files: changes.files,
      isFile: (file) => isRegularFile(path.join(absRoot, file)),
      read: (file, maxBytes) => readWorkingText(path.join(absRoot, file), maxBytes),
    });
  } else {
    const listed = listWorkingFiles(absRoot);
    if (listed) scanListed(listed);
    else walk(absRoot, 0);
  }

  const rootPkg = packageJsonFiles.find((p) => p.relPath === 'package.json')?.parsed;
  const rootPyproject = pythonDepFiles.find((p) => p.relPath === 'pyproject.toml')?.content;
  const rootCargo = rustDepFiles.find((r) => r.relPath === 'Cargo.toml')?.content;
  const pyNameMatch = rootPyproject?.match(/^\s*name\s*=\s*["']([^"']+)["']/m);
  const pyVersionMatch = rootPyproject?.match(/^\s*version\s*=\s*["']([^"']+)["']/m);
  const cargoNameMatch = rootCargo?.match(/\[package\][\s\S]*?^\s*name\s*=\s*["']([^"']+)["']/m);
  const cargoVersionMatch = rootCargo?.match(/\[package\][\s\S]*?^\s*version\s*=\s*["']([^"']+)["']/m);
  const dirBaseName = path.basename(absRoot);
  const projectName =
    (typeof rootPkg?.name === 'string' && rootPkg.name.trim()) ||
    pyNameMatch?.[1]?.trim() ||
    cargoNameMatch?.[1]?.trim() ||
    crxoConfig?.projectSlug ||
    dirBaseName;
  const projectVersion =
    (typeof rootPkg?.version === 'string' ? rootPkg.version.trim() : undefined) ??
    pyVersionMatch?.[1]?.trim() ??
    cargoVersionMatch?.[1]?.trim();

  const gitCommitSha = snapshot?.commit ?? 'unknown';
  // A branch can advance independently of a pinned scan. Only record it for working copies.
  const gitBranch = snapshot ? undefined : runGit(absRoot, ['rev-parse', '--abbrev-ref', 'HEAD']);
  const repoIdentifier = sanitizeGitRemote(
    runGit(absRoot, ['config', '--get', 'remote.origin.url']),
  );

  return {
    rootDir: absRoot,
    gitCommitSha,
    provenance: snapshot ? { source: 'git-commit', tree: snapshot.tree } : { source: 'working-copy' },
    gitBranch,
    repoIdentifier,
    projectName,
    projectVersion,
    crxoConfig,
    allRelPaths,
    packageJsonFiles,
    pythonDepFiles,
    rustDepFiles,
    sourceFiles,
    mcpConfigFiles,
    agentConfigFiles,
    agentSkillFiles,
    sqlMigrationFiles,
    schemaFiles,
    webhookRouteFiles,
    apiRouteFiles,
    iacAndRegionFiles,
    gitignoreFile,
    envExampleFiles,
    agentIgnoreFiles,
    lockfiles,
    wellKnownFiles,
  };
}
