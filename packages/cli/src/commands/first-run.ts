import { createInterface } from 'node:readline';

// Explicit commands, redirected streams and CI must never wait for input.
export function isGuidedRun(args: string[], input: boolean | undefined, output: boolean | undefined, env: NodeJS.ProcessEnv) {
  return args.length === 0 && !!input && !!output && !env.CI && !env.GITHUB_ACTIONS &&
    env.TERM !== 'dumb' && env.CRXO_INTERACTIVE !== '0';
}

function ask(question: string): Promise<string> {
  return new Promise(resolve => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    rl.once('SIGINT', () => rl.close());
    rl.once('close', () => resolve(''));
    rl.question(question, answer => {
      resolve(answer);
      rl.close();
    });
  });
}

// Keep the destination visible. Custom insecure endpoints require an explicit
// preview command outside this shortcut. Never echo credentials or query data.
function previewDestination(base: string): string | undefined {
  try {
    const url = new URL(base);
    if (url.username || url.password || url.search || url.hash || url.pathname !== '/') return;
    if (url.protocol === 'https:' ||
        (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))) {
      return url.origin;
    }
  } catch {
    // An invalid preview URL should not interrupt a local audit.
  }
}

export async function guideFirstRun(options: {
  scoped: boolean;
  apiBaseUrl: string;
  setup: () => number;
  preview: (commit?: 'HEAD') => Promise<number>;
}, prompt = ask): Promise<number> {
  const destination = options.scoped && previewDestination(options.apiBaseUrl);
  const choice = (await prompt([
    '',
    '[c] Add a GitHub Actions review. Write missing setup files only. Review before committing.',
    ...(destination ? ['[p] Prepare a 48-hour unlisted preview. Confirm the upload next.'] : []),
    'Press Enter to finish locally. Choose an option ',
  ].join('\n'))).trim().toLowerCase();

  if (choice === 'c') return options.setup();
  if (choice === 'p' && destination) {
    const answer = await prompt([
      '',
      `Rescan and send report metadata to ${destination}?`,
      'This includes project identifiers, configuration evidence, file references and findings.',
      'Anyone with the preview link can read it. Public listing requires a separate decision.',
      'Type HEAD to send metadata from the last Git commit only (ignores local edits).',
      'Type yes to preview the current project. Press Enter to cancel ',
    ].join('\n'));
    if (answer.trim().toUpperCase() === 'HEAD') return options.preview('HEAD');
    if (answer.trim().toLowerCase() === 'yes') return options.preview();
  }
  return 0;
}
