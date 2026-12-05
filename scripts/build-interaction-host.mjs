import { build } from 'esbuild';
import { isBuiltin } from 'node:module';
import { writeFile } from 'node:fs/promises';

// Fixed, computer-only service payload. The bundler's graph is checked
// before writing output; no application modules outside this boundary.
const allowed = new Set([
  'src/interaction-host.ts', 'src/security/inherited-interaction-host.ts',
  'src/security/scoped-computer-host.ts', 'src/security/managed-mcp-http.ts',
  'src/handlers/scoped-computer.ts', 'src/tools/computer-snapshot-schema.ts',
  'src/tools/mcp-json-schema.ts', 'src/version.ts',
]);
const result = await build({
  entryPoints: ['src/interaction-host.ts'],
  outfile: 'dist/interaction-host.bundle.mjs',
  bundle: true, platform: 'node', format: 'esm', target: 'node24',
  metafile: true, write: false, legalComments: 'inline',
  banner: { js: 'import { createRequire as __rdcCreateRequire } from "node:module"; const require = __rdcCreateRequire(import.meta.url);' },
});
if (result.warnings.length || result.outputFiles.length !== 1) throw Error('E_INTERACTION_BUNDLE');
for (const name of Object.keys(result.metafile.inputs)) {
  if (!name.startsWith('node_modules/') && !allowed.has(name)) throw Error('E_INTERACTION_BUNDLE_INPUT: ' + name);
}
for (const output of Object.values(result.metafile.outputs)) {
  if (output.imports.some(entry => !entry.external || !isBuiltin(entry.path))) throw Error('E_INTERACTION_BUNDLE_EXTERNAL');
}
await writeFile(result.outputFiles[0].path, result.outputFiles[0].contents);
