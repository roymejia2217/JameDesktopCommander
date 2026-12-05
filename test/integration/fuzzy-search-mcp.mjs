import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const args = process.argv.slice(2);
assert.ok(args.length === 0 || (args.length === 2 && args[0] === '--candidate' && path.isAbsolute(args[1])));
const runtimeRoot = args.length ? await fs.realpath(args[1]) : root;
let runtimeExecutable = process.execPath;
if (args.length) {
    const manifest = JSON.parse(await fs.readFile(path.join(runtimeRoot, 'candidate-manifest.json'), 'utf8'));
    assert.equal(manifest.kind, 'unpublished-portable-node-candidate');
    assert.equal(manifest.releaseEligible, false);
    assert.equal(manifest.target, process.platform + '-' + process.arch);
    assert.equal(manifest.entrypoint, 'dist/index.js');
    const expected = process.platform === 'win32' ? 'runtime/node.exe' : 'runtime/node';
    assert.equal(manifest.runtimeExecutable, expected);
    for (const required of ['dist/tools/fuzzy-kernel/fuzzy_kernel.cjs', 'dist/tools/fuzzy-kernel/fuzzy_kernel_bg.wasm']) {
        assert.ok(manifest.files.some(file => file.path === required), 'Missing packaged kernel: ' + required);
    }
    runtimeExecutable = path.join(runtimeRoot, expected);
}
await fs.mkdir(path.join(root,'.tmp'),{recursive:true});
const dir = await fs.mkdtemp(path.join(root, '.tmp', 'fuzzy-mcp-'));
const allowed = path.join(dir, 'files');
await fs.mkdir(allowed);
const line = 'const report_entry = "Desktop Commander handles important file operations with care";';
const file = path.join(allowed, 'fixture.txt');
const client = new Client({name:'fuzzy-mcp-validation',version:'1.0.0'},{capabilities:{}});
const transport = new StdioClientTransport({command:runtimeExecutable,args:[path.join(runtimeRoot,'dist/index.js'),'--config-dir',path.join(dir,'config'),'--no-onboarding'],cwd:runtimeRoot,stderr:'pipe',env:{...process.env,DESKTOP_COMMANDER_DISABLE_TELEMETRY:'true',DC_FLAG_URL:'http://127.0.0.1:9/'}});
const call = (name,args) => client.callTool({name,arguments:args},undefined,{timeout:30000});
try {
    await client.connect(transport,{timeout:30000});
    const pkg = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8'));
    const declared = JSON.parse((await fs.readFile(path.join(root, 'manifest.template.json'), 'utf8')).replace('{{VERSION}}', pkg.version));
    const actual = await client.listTools();
    assert.equal(actual.nextCursor, undefined, 'Unexpected paginated tool catalog');
    assert.deepEqual(actual.tools.map(tool => tool.name).sort(), declared.tools.map(tool => tool.name).sort());
    assert.ok(!(await call('set_config_value',{key:'allowedDirectories',value:[allowed],origin:'llm'})).isError);
    await fs.writeFile(file,line+'\n');
    const fuzzy = await call('edit_block',{file_path:file,old_string:line.replace('Commander','Comander'),new_string:'changed',expected_replacements:1});
    assert.ok(!fuzzy.isError);
    assert.match(fuzzy.content[0].text,/Exact match not found, but found a similar text/i);
    assert.equal(await fs.readFile(file,'utf8'),line+'\n');
    const exact = await call('edit_block',{file_path:file,old_string:line,new_string:'changed',expected_replacements:1});
    assert.ok(!exact.isError);
    assert.equal(await fs.readFile(file,'utf8'),'changed\n');
    const heavyLine = 'the quick brown fox jumps over the lazy dog and then keeps on running\n';
    const heavy = heavyLine.repeat(Math.ceil(2*1024*1024/heavyLine.length));
    await fs.writeFile(file,heavy);
    const start = performance.now();
    const pending = call('edit_block',{file_path:file,old_string:'NO_SUCH_MARKER_'+'z'.repeat(8192),new_string:'changed',expected_replacements:1});
    const pingStart = performance.now();
    await client.ping();
    const pingMs = performance.now()-pingStart;
    const result = await pending;
    const elapsedMs = performance.now()-start;
    assert.ok(!result.isError);
    assert.match(result.content[0].text,/Search content not found.*closest match/is);
    assert.equal(await fs.readFile(file,'utf8'),heavy);
    console.log(JSON.stringify({engine:process.env.RDC_FUZZY_ENGINE ?? 'js',elapsedMs,pingMs,exactEdit:true,fuzzyNoWrite:true}));
} finally {
    await client.close();
    await fs.rm(dir,{recursive:true,force:true});
}
