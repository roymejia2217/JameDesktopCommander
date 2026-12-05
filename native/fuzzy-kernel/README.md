# RDC fuzzy-search kernel

Experimental opt-in CPU accelerator. The default runtime remains TypeScript. No new native Node addon, authority, filesystem or network capability is introduced. Only the existing fuzzy worker selects the accelerator at process startup.

## Reproduce

Use Node.js 24, Rust 1.97.0 with `wasm32-unknown-unknown`, and wasm-bindgen-cli 0.2.130. Run `npm ci --ignore-scripts`, `npm run build`, then `npm run build:fuzzy-kernel`. The generated files live under `dist/tools/fuzzy-kernel`; rebuilding ordinary TypeScript removes them. Set `RDC_FUZZY_ENGINE=wasm` only on the separately built candidate. Unset it and restart the candidate to revert.

Run `node --test benchmarks/fuzzy-kernel-parity.test.mjs test/integration/fuzzy-search-wasm.mjs`. With the opt-in set, run `node test/integration/fuzzy-search-mcp.mjs`. Benchmark the same workload with and without the opt-in using the MCP test and `node --env-file=test/test.env --import=./test/setup-test-environment.js benchmarks/fuzzy-search.mjs --worker`.

## Migration evidence

Rust Anything 5.1.1 analyze/profile/bridge/record/diff/gate/bench were executed in a disposable research directory using synthetic data. The prototype matched 379/379 recorded cases with no dropped cases, known differences or numeric tolerance. The tool's held-out fuzz step does not support this WASM bridge; the integrated engine instead has an independent 3,000-case differential test (2,409 accelerated, 591 UTF-16 fallback cases). The Rust Anything reference and input generator are in `benchmarks/`. Timing is intentionally excluded from equality, while result, offsets and iteration metrics are checked.

Windows local MCP acceptance on a 2 MiB document with an absent 8 KiB query: baseline 7895.32 ms, opt-in 4385.44 ms; exact edit succeeded and approximate matching did not write. These are local sample measurements, not a universal performance guarantee. Worker startup dominates small workloads. No blanket speedup or production activation is asserted.

## Release boundary

The adapter only accepts well-formed UTF-16, text up to 4 Mi code units and queries up to 16 Ki code units. The original implementation remains the fallback. The existing worker timeout is preserved; an integration test verifies worker cancellation. CI must pass on Windows and Linux; production packaging, activation and rollback acceptance are separate gates. No modification to the installed runtime is needed to reproduce this candidate.
