import { defineConfig } from 'tsup';

// Ship the scanner with the Action. Never install or execute the target project's dependencies.
export default defineConfig({
  entry: { review: 'src/action.ts' }, format: ['esm'], platform: 'node', target: 'node24',
  outDir: 'action-build', outExtension: () => ({ js: '.mjs' }),
  splitting: false, minify: true, clean: true, noExternal: [/.*/],
});
