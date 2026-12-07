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

/**
 * One prompt. Choosing p is the consent: the line says what is sent, where it
 * goes and who can read it. Enter sends nothing.
 */
export async function guideFirstRun(options: {
  scoped: boolean;
  apiBaseUrl: string;
  setup: () => number;
  preview: () => Promise<number>;
}, prompt = ask): Promise<number> {
  const destination = options.scoped && previewDestination(options.apiBaseUrl);
  const choice = (await prompt([
    '',
    ...(destination
      ? [`[p] Get your score link. Sends this report to ${destination}, never your code. Anyone with the link can read it for 48 hours.`]
      : []),
    '[c] Check every pull request. Adds a GitHub Actions workflow, .agentignore and crxo.config.json.',
    'Enter to finish. ',
  ].join('\n'))).trim().toLowerCase();

  if (choice === 'p' && destination) return options.preview();
  if (choice === 'c') return options.setup();
  return 0;
}
