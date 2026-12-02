import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm'],
  clean: true,
  minify: true,
  treeshake: true,
  splitting: false,
  target: 'node20',
  platform: 'node',
  noExternal: ['@crxo/schema', '@crxo/skill'],
  banner: {
    js: '#!/usr/bin/env node',
  },
});
