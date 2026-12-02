import {
  installCrxoSkills,
  type SupportedAgentTarget,
} from '@crxo/skill';

export interface InstallCommandOptions {
  cwd: string;
  all: boolean;
  targets?: SupportedAgentTarget[];
  includeGuardrails: boolean;
}

export function executeInstallCommand(options: InstallCommandOptions): number {
  const result = installCrxoSkills({
    cwd: options.cwd,
    all: options.all,
    targets: options.targets,
    includeGuardrails: options.includeGuardrails,
  });

  const lines: string[] = [
    '',
    'CRXO Multi-Agent Skill Installer',
    '----------------------------------------------------------------------',
    `Detected agent environments: ${result.detectedTargets.length > 0 ? result.detectedTargets.join(', ') : 'none (installed defaults)'}`,
    `Installed targets:           ${result.installedTargets.join(', ')}`,
    'Files written:',
    ...result.writtenFiles.map((f) => `  + ${f}`),
  ];

  if (result.skippedFiles.length > 0) {
    lines.push('Preserved existing files:', ...result.skippedFiles.map((f) => `  = ${f}`));
  }

  lines.push('', 'Invoke `/crxo audit` or `/crxo init` inside your coding agent to run local checks.', '');
  process.stdout.write(lines.join('\n'));
  return 0;
}
