import { createRequire } from 'node:module';
import type { FuzzyMatch, FuzzySearchMetrics } from './fuzzySearchCore.js';

type Kernel = (text: string, query: string) => Float64Array;
let kernel: Kernel | undefined;
const load = (): Kernel => {
    if (!kernel) {
        const module = createRequire(import.meta.url)('./fuzzy-kernel/fuzzy_kernel.cjs') as { fuzzyKernelTimed?: unknown };
        if (typeof module.fuzzyKernelTimed !== 'function') throw new Error('E_FUZZY_WASM_CONTRACT');
        kernel = module.fuzzyKernelTimed as Kernel;
    }
    return kernel;
};

/** Pure CPU-only candidate. The original JS implementation handles inputs
 * outside the bounded WASM contract, including lone UTF-16 surrogates. */
export function tryRustFuzzySearch(text: string, query: string): {
    result: FuzzyMatch; iterative: FuzzySearchMetrics['iterative'];
} | null {
    if (text.length > 4 * 1024 * 1024 || query.length > 16 * 1024 ||
        /[\uD800-\uDFFF]/u.test(text) || /[\uD800-\uDFFF]/u.test(query)) return null;
    const output = load()(text, query);
    if (!(output instanceof Float64Array) || output.length !== 6) throw new Error('E_FUZZY_WASM_CONTRACT');
    const [start, end, distance, iterations, segmentLength, elapsed] = output;
    const bound = Math.max(text.length, query.length);
    if (![start, end, distance, iterations, segmentLength].every(Number.isSafeInteger) ||
        start < 0 || end < 0 || start > text.length || end > text.length ||
        distance < 0 || distance > bound || iterations < -1 || iterations > bound ||
        segmentLength < 0 || segmentLength > text.length ||
        !Number.isFinite(elapsed) || elapsed < 0 ||
        (iterations === -1 && (segmentLength !== 0 || elapsed !== 0))) {
        throw new Error('E_FUZZY_WASM_CONTRACT');
    }
    return {
        result: { start, end, value: text.substring(start, end), distance },
        iterative: iterations === -1 ? null : {
            execution_time_ms: elapsed, iterations, segment_length: segmentLength,
            query_length: query.length, final_distance: distance,
        },
    };
}
