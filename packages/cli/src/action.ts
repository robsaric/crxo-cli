import { appendFileSync, readFileSync } from 'node:fs';
import { review } from './commands/review';

try {
  const { GITHUB_EVENT_NAME: event, GITHUB_EVENT_PATH: file, INPUT_BASE: base = 'auto' } = process.env;
  let ref = base;
  if (base === 'auto') {
    ref = 'none';
    if (event === 'pull_request' || event === 'push') {
      const payload = JSON.parse(readFileSync(file!, 'utf8'));
      ref = event === 'push' ? payload.before : payload.pull_request?.base?.sha;
      if (!ref) throw new Error('Missing event revision');
      if (event === 'push' && /^0{40}$/.test(ref)) ref = 'none';
    }
  }
  const result = review(process.cwd(), ref, process.env.INPUT_GATE || 'report', process.env.INPUT_EXPECTED);
  appendFileSync(process.env.GITHUB_OUTPUT!, Object.entries(result.outputs)
    .map(([key, value]) => key + '=' + value + '\n').join(''));
  appendFileSync(process.env.GITHUB_STEP_SUMMARY!, result.summary);
  console.log(result.summary);
  if (result.stop) process.exitCode = 1;
} catch {
  // Errors can contain private paths, Git output or untrusted workflow commands.
  console.error('CRXO could not complete the review. Check the gate, repository root, expected SHA and baseline availability (checkout fetch-depth: 0). No comparison can be inferred.');
  process.exitCode = 2;
}
