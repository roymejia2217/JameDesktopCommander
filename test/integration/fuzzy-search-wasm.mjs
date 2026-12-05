import test from 'node:test';
import assert from 'node:assert/strict';
import { runFuzzySearch } from '../../dist/tools/fuzzySearchCore.js';
import { tryRustFuzzySearch } from '../../dist/tools/fuzzySearchWasm.js';

test('compiled WASM adapter preserves result and iterative telemetry contract', () => {
    const exact = 'const report_entry = "Desktop Commander handles important file operations with care";';
    for (const [text, query] of [
        ['prefix\r\n' + exact, exact.replace('Commander','Comander')],
        ['😀X', '😀'],
        ['abcd\nxyz123', 'abcx\nxyz123'],
        ['', 'abc'], ['abc', ''], ['\uD800a', 'a'],
    ]) {
        const baseline = runFuzzySearch(text, query);
        const accelerated = tryRustFuzzySearch(text, query);
        if (!text.isWellFormed() || !query.isWellFormed()) {
            assert.equal(accelerated, null);
        } else {
            assert.ok(accelerated);
            assert.deepEqual(accelerated.result, baseline.result);
            const stable = value => value && { ...value, execution_time_ms: 0 };
            assert.deepEqual(stable(accelerated.iterative), stable(baseline.metrics.iterative));
            if (accelerated.iterative) assert.ok(accelerated.iterative.execution_time_ms >= 0);
        }
        const selected = runFuzzySearch(text, query, tryRustFuzzySearch);
        assert.deepEqual(selected.result, baseline.result);
    }
});


test('large absent query uses the kernel and preserves the greedy match', () => {
    const line = 'the quick brown fox jumps over the lazy dog and then keeps on running\n';
    const text = line.repeat(Math.ceil(2 * 1024 * 1024 / line.length));
    const query = 'NO_SUCH_MARKER_' + 'z'.repeat(8192);
    const actual = tryRustFuzzySearch(text, query);
    assert.ok(actual, 'the known expensive workload must use Rust');
    const expected = runFuzzySearch(text, query);
    assert.deepEqual(actual.result, expected.result);
    assert.deepEqual({...actual.iterative, execution_time_ms: 0}, {...expected.metrics.iterative, execution_time_ms: 0});
    assert.equal(tryRustFuzzySearch('a'.repeat(4 * 1024 * 1024 + 1), 'a'), null);
    assert.equal(tryRustFuzzySearch('a', 'a'.repeat(16385)), null);
});

test('a running WASM search can be terminated by its worker owner', {timeout:10000}, async () => {
    const {Worker}=await import('node:worker_threads');
    const {once}=await import('node:events');
    const moduleUrl=new URL('../../dist/tools/fuzzySearchWasm.js',import.meta.url).href;
    const worker=new Worker(`const {parentPort,workerData}=require('node:worker_threads'); (async()=>{const {tryRustFuzzySearch}=await import(workerData); parentPort.postMessage('running'); tryRustFuzzySearch('the quick brown fox jumps over the lazy dog\\n'.repeat(70000),'NO_SUCH_MARKER_'+'z'.repeat(15000)); parentPort.postMessage('finished');})().catch(e=>{throw e});`,{eval:true,workerData:moduleUrl});
    try {
        const [message]=await once(worker,'message');
        assert.equal(message,'running');
        // Let the worker enter the deliberately expensive calculation before cancellation.
        await new Promise(resolve=>setTimeout(resolve,200));
        const start=performance.now();
        assert.equal(await worker.terminate(),1);
        assert.ok(performance.now()-start<2000,'termination must not wait for the heavy calculation');
    } finally {await worker.terminate();}
});
