import { runFuzzySearch } from '../src/tools/fuzzySearchCore.ts';

// Reference for differential migration only. Timing is measured separately;
// offsets, distance, iterations and segment length are stable behavior.
export function fuzzyKernel(text: string, query: string): number[] {
    // wasm-bindgen cannot represent lone surrogates as Rust String. The
    // eventual adapter must retain the JS path for those inputs.
    if (/[\uD800-\uDFFF]/u.test(text) || /[\uD800-\uDFFF]/u.test(query)) {
        throw new TypeError('Invalid UTF-16');
    }
    const { result, metrics } = runFuzzySearch(text, query);
    return [result.start, result.end, result.distance,
        metrics.iterative?.iterations ?? -1, metrics.iterative?.segment_length ?? 0];
}
