//! CPU-only search kernel. No filesystem, process, network or authority imports.
#![forbid(unsafe_code)]

pub mod port;

#[cfg(target_arch = "wasm32")]
mod bindings {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_namespace = performance, js_name = now)]
        fn monotonic_now() -> f64;
    }

    #[wasm_bindgen(js_name = fuzzyKernelTimed)]
    pub fn fuzzy_kernel_timed(text: String, query: String) -> Vec<f64> {
        super::port::fuzzy_kernel_timed(&text, &query, monotonic_now)
    }
}
