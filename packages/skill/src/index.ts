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

export const CANONICAL_CRXO_SKILL_BODY = `# CRXO AI Procurement & Trust Skill (/crxo)

Use this skill whenever the user invokes /crxo audit, /crxo init, adds an LLM SDK or MCP server, updates webhook or database security controls, or prepares a repository for an enterprise buyer security review.

## Hard Privacy & Evidence Rules
1. Never upload raw source code, .env secrets, or git diffs to external servers.
2. Run deterministic local verification via \`npx @crxo/cli audit\` first. Only run \`npx @crxo/cli preview\` when the user explicitly requests a 48-hour hosted AI Trust Passport preview containing strictly the sanitized CycloneDX 1.7 manifest.
3. Never fabricate SOC 2 Type II dates, penetration test reports, or ZDR agreements absent from code or \`crxo.config.json\`.

## /crxo audit Workflow
1. Execute \`npx @crxo/cli audit --json\` in the repository root.
2. Review findings for CRXO-001 through CRXO-020.
3. Remediate all \`blocker\` findings immediately:
   - CRXO-004: Commercial API endpoints only (no consumer proxies or prompt dumps).
   - CRXO-007: Pin exact semver versions on every npx/uvx MCP server (CVE-2026-47751).
   - CRXO-008: Remove allowedTools: ["*"], autoApprove, and unreviewed pre-trust shell hooks (CVE-2025-59536).
   - CRXO-009: Remove literal API keys or Bearer tokens from MCP/agent configs (CVE-2026-21852).
   - CRXO-011: Ensure .gitignore excludes .env and .env.*.
   - CRXO-016: Verify HMAC/cryptographic signatures on inbound webhooks (AICM I&S-02).
   - CRXO-018: Commit a deterministic lockfile with HTTPS-only dependencies.
4. Re-run \`npx @crxo/cli audit\` until exit code is 0 and AI-TRUST.md + .crxo/ai-trust.json are updated.

## /crxo init Workflow
1. Run \`npx @crxo/cli init --ci --json\` to create \`.agentignore\`, starter \`crxo.config.json\`, and \`.github/workflows/crxo-ai-trust.yml\` (GitHub Actions SARIF 2.1.0 + drift verification) in one non-interactive step.
2. Run \`npx @crxo/cli audit --json\` and summarize the AI Trust Score, blockers, and detected subprocessors.
3. For PR security fixes, export \`npx @crxo/cli audit --sarif-out .crxo/crxo.sarif\` to interoperate with Claude Security or GitHub Code Scanning.
`;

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
      return {
        relativePath: '.agents/skills/crxo/SKILL.md',
        content: `---\nname: crxo\ndescription: Run deterministic CRXO AI procurement checks (CRXO-001..CRXO-020), generate CycloneDX 1.7 ai-trust.json manifests, and enforce MCP/ZDR guardrails.\n---\n\n${CANONICAL_CRXO_SKILL_BODY}`,
      };
    case 'claude':
      return {
        relativePath: '.claude/skills/crxo/SKILL.md',
        content: `---\nname: crxo\ndescription: Run deterministic CRXO AI procurement checks (CRXO-001..CRXO-020), generate CycloneDX 1.7 ai-trust.json manifests, and enforce MCP/ZDR guardrails.\n---\n\n${CANONICAL_CRXO_SKILL_BODY}`,
      };
    case 'cursor':
      return {
        relativePath: '.cursor/rules/crxo.mdc',
        content: `---\ndescription: CRXO AI procurement verification, MCP security pinning, and CycloneDX 1.7 AI-BOM guardrails.\nglobs: "**/*"\nalwaysApply: false\n---\n\n${CANONICAL_CRXO_SKILL_BODY}`,
      };
    case 'codex':
      return {
        relativePath: '.codex/skills/crxo/SKILL.md',
        content: `---\nname: crxo\ndescription: Run deterministic CRXO AI procurement checks (CRXO-001..CRXO-020), generate CycloneDX 1.7 ai-trust.json manifests, and enforce MCP/ZDR guardrails.\n---\n\n${CANONICAL_CRXO_SKILL_BODY}`,
      };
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
