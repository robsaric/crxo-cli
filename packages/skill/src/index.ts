import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export type SupportedAgentTarget = 'antigravity' | 'claude' | 'cursor' | 'codex';

export interface InstallSkillOptions {
  cwd: string;
  targets?: SupportedAgentTarget[];
  all?: boolean;
  includeGuardrails?: boolean;
  includeHomeDetection?: boolean;
  homeDir?: string;
}

export interface InstallSkillResult {
  detectedTargets: SupportedAgentTarget[];
  installedTargets: SupportedAgentTarget[];
  writtenFiles: string[];
  skippedFiles: string[];
}

/**
 * The @crxo/cli release every command in the skill runs. A release moves it with
 * packages/cli/package.json, and SKILL.md with it; the skill tests fail until all agree.
 */
export const CRXO_CLI_VERSION = '0.4.4';

const CLI = `npx @crxo/cli@${CRXO_CLI_VERSION}`;

/** Frontmatter description. No ": " in it, so it stays a plain YAML scalar. */
export const CRXO_SKILL_DESCRIPTION =
  "Run CRXO's 26 deterministic AI security checks on this repository (models, data retention, MCP servers, agent tools, secrets, webhooks) without uploading source code, then fix what fails. Use for /crxo audit, /crxo init, an AI Trust Score, or before a buyer's security review.";

export const CANONICAL_CRXO_SKILL_BODY = `# CRXO (/crxo)

Use this skill when the user runs /crxo audit or /crxo init, asks for an AI Trust Score, adds an LLM SDK, model, MCP server, agent tool or webhook, or prepares a repository for a buyer's security review.

## Rules
1. Run everything locally. Do not upload source code, \`.env\` values, secrets or Git diffs.
2. Run \`${CLI} preview\` only when the user asks for a score link. It returns an unlisted link that lasts 48 hours and sends the sanitized manifest (what \`.crxo/ai-trust.json\` holds), never source code.
3. Do not invent SOC 2 dates, penetration test reports or zero-data-retention agreements that are not in the code or \`crxo.config.json\`.

## /crxo audit
1. Run \`${CLI} audit --json\` in the repository root. It runs 26 deterministic checks (CRXO-001 to CRXO-026) in 16 seconds, download included, with no login and no LLM tokens. Exit code 0 means no blocker; 1 means at least one.
2. Fix \`blocker\` findings first. Each finding names the file and what to change.
3. Run \`${CLI} audit\` again until it exits 0. It refreshes \`AI-TRUST.md\` and \`.crxo/ai-trust.json\`.

## /crxo init
1. Run \`${CLI} init --ci --json\`. It writes \`.agentignore\`, a starter \`crxo.config.json\` and a GitHub Actions workflow.
2. Run \`${CLI} audit --json\` and summarize the AI Trust Score, the blockers and the AI providers found.

## Also
- SARIF 2.1.0 for GitHub Code Scanning or Claude Security: \`${CLI} audit --sarif-out .crxo/crxo.sarif\`
- Fail CI when a model, subprocessor or MCP server changes: \`${CLI} diff --fail-on-drift\`
- The 26 checks and the docs: https://crxo.com/cli
`;

/** The published SKILL.md: packages/skill/SKILL.md, the public repo's skill and the Claude plugin's. */
export function renderSkillMarkdown(): string {
  return `---\nname: crxo\ndescription: ${CRXO_SKILL_DESCRIPTION}\n---\n\n${CANONICAL_CRXO_SKILL_BODY}`;
}

export const DEFAULT_AGENTIGNORE_TEMPLATE = `# CRXO Agent Context Isolation (.agentignore)
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
id_rsa*
id_ed25519*
.crxo/credentials.json
*.sql.dump
*.dump
secrets/
credentials/
`;

function renderProviderSkillFile(target: SupportedAgentTarget): {
  relativePath: string;
  content: string;
} {
  switch (target) {
    case 'antigravity':
      return { relativePath: '.agents/skills/crxo/SKILL.md', content: renderSkillMarkdown() };
    case 'claude':
      return { relativePath: '.claude/skills/crxo/SKILL.md', content: renderSkillMarkdown() };
    case 'cursor':
      return {
        relativePath: '.cursor/rules/crxo.mdc',
        content: `---\ndescription: ${CRXO_SKILL_DESCRIPTION}\nglobs: "**/*"\nalwaysApply: false\n---\n\n${CANONICAL_CRXO_SKILL_BODY}`,
      };
    case 'codex':
      // Codex reads repository skills from .agents/skills, the folder Antigravity uses
      // (OpenAI, "Build skills": "For repositories, Codex scans .agents/skills in every
      // directory from your current working directory up to the repository root.").
      return { relativePath: '.agents/skills/crxo/SKILL.md', content: renderSkillMarkdown() };
  }
}

export function detectAgentTargets(
  cwd: string,
  options?: { includeHome?: boolean; homeDir?: string },
): SupportedAgentTarget[] {
  const includeHome = options?.includeHome !== false;
  const home = options?.homeDir ?? os.homedir();
  const detected: SupportedAgentTarget[] = [];

  if (
    fs.existsSync(path.join(cwd, '.agents')) ||
    fs.existsSync(path.join(cwd, 'AGENTS.md')) ||
    (includeHome && fs.existsSync(path.join(home, '.gemini', 'antigravity')))
  ) {
    detected.push('antigravity');
  }
  if (
    fs.existsSync(path.join(cwd, '.claude')) ||
    fs.existsSync(path.join(cwd, 'CLAUDE.md')) ||
    (includeHome && fs.existsSync(path.join(home, '.claude')))
  ) {
    detected.push('claude');
  }
  if (
    fs.existsSync(path.join(cwd, '.cursor')) ||
    fs.existsSync(path.join(cwd, '.cursorrules')) ||
    (includeHome && fs.existsSync(path.join(home, '.cursor')))
  ) {
    detected.push('cursor');
  }
  if (
    fs.existsSync(path.join(cwd, '.codex')) ||
    (includeHome && fs.existsSync(path.join(home, '.codex')))
  ) {
    detected.push('codex');
  }
  return detected;
}

export function installCrxoSkills(options: InstallSkillOptions): InstallSkillResult {
  const detectedTargets = detectAgentTargets(options.cwd, {
    includeHome: options.includeHomeDetection,
    homeDir: options.homeDir,
  });
  const allTargets: SupportedAgentTarget[] = ['antigravity', 'claude', 'cursor', 'codex'];

  let targetsToInstall: SupportedAgentTarget[];
  if (options.targets && options.targets.length > 0) {
    targetsToInstall = options.targets;
  } else if (options.all || detectedTargets.length === 0) {
    targetsToInstall = allTargets;
  } else {
    targetsToInstall = detectedTargets;
  }

  const writtenFiles: string[] = [];
  const skippedFiles: string[] = [];

  for (const target of targetsToInstall) {
    const rendered = renderProviderSkillFile(target);
    // Antigravity and Codex share .agents/skills/crxo/SKILL.md: write it once.
    if (writtenFiles.includes(rendered.relativePath)) continue;
    const fullPath = path.join(options.cwd, rendered.relativePath);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, rendered.content, 'utf8');
    writtenFiles.push(rendered.relativePath);
  }

  if (options.includeGuardrails !== false) {
    const agentIgnorePath = path.join(options.cwd, '.agentignore');
    if (!fs.existsSync(agentIgnorePath)) {
      fs.writeFileSync(agentIgnorePath, DEFAULT_AGENTIGNORE_TEMPLATE, 'utf8');
      writtenFiles.push('.agentignore');
    } else {
      skippedFiles.push('.agentignore');
    }
  }

  return {
    detectedTargets,
    installedTargets: targetsToInstall,
    writtenFiles,
    skippedFiles,
  };
}
