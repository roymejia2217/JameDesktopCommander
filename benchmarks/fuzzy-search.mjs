import { performance } from 'node:perf_hooks';
import assert from 'node:assert/strict';
import { tryRustFuzzySearch } from '../dist/tools/fuzzySearchWasm.js';
const { runFuzzySearch } = await import('../dist/tools/fuzzySearchCore.js');
const worker = process.argv.includes('--worker');
const rust = worker ? process.env.RDC_FUZZY_ENGINE === 'wasm' : process.argv.includes('--rust');
const search = worker
    ? (await import('../dist/tools/fuzzySearch.js')).runFuzzySearchInWorker
    : async (text, query) => runFuzzySearch(text, query, rust ? tryRustFuzzySearch : undefined).result;

// Deterministic synthetic source text, not recorded production file contents.
const line = 'const report_entry = "Desktop Commander handles important file operations with care";';
const near = line.replace('Commander', 'Comander');
const similar = Array.from({ length: 1000 }, (_, i) =>
    line.replace('report_entry', 'example_' + String(i).padStart(5, '0')).replace('important', 'unrelated'));
const cases = [
    { name: 'near-line', text: [...similar, line].join('\r\n'), query: near },
    { name: 'multiline', text: similar.slice(0, 300).join('\n'), query: similar[180] + '\n' + similar[181].replace('Commander', 'Comander') },
    { name: 'short-query', text: similar.slice(0, 300).join('\n'), query: 'report_entry' },
    { name: 'large-fallback', text: Array.from({ length: 14000 }, (_, i) => similar[i % similar.length]).join('\n'), query: near },
];
for (const { name, text, query } of cases) {
    const expected = runFuzzySearch(text, query).result;
    if (name === 'near-line') assert.equal(expected.value, line);
    for (let i = 0; i < 5; i++) await search(text, query);
    const times = [];
    for (let i = 0; i < 25; i++) {
        const start = performance.now();
        const actual = await search(text, query);
        times.push(performance.now() - start);
        assert.deepEqual(actual, expected);
    }
    times.sort((a, b) => a - b);
    console.log(JSON.stringify({ name, worker, rust, length: text.length, queryLength: query.length, samples: times.length,
        p50Ms: times[12], p95Ms: times[23], resultDistance: expected.distance }));
}
