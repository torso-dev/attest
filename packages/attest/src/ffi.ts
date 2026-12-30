/**
 * The verifier's WebAssembly, opened once (Node, and bundlers that copy `.wasm` assets).
 *
 * Top-level await: by the time any module that imports this one runs, the module is open, so the
 * server API is synchronous. The `.wasm` URL is written the way bundlers recognise and rewrite.
 */
import { uniffiInitAsync } from "./generated/wasm/index";
import nativeModule from "./generated/wasm/torso_attest-ffi";

export * from "./generated/wasm/torso_attest";

await uniffiInitAsync(new URL("./generated/wasm/torso_attest_ffi.wasm", import.meta.url));

// The runtime lowers each argument into a view over wasm memory, but copies string arguments in
// as the call is dispatched. When that copy grows memory, earlier views detach and Rust receives
// an empty buffer. Lowering onto the JS heap makes each argument a fresh copy at dispatch, which
// is safe whatever grows.
nativeModule().rustbuffer_alloc = (n: number) => new Uint8Array(n);
