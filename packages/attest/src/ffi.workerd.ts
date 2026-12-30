/**
 * `./ffi` on Cloudflare Workers (the `workerd` export condition; see `tsdown.config.ts`).
 *
 * A Worker can't fetch a file that sits beside its code, so it imports the `.wasm`: Cloudflare
 * compiles it when the Worker is deployed, and the import is a `WebAssembly.Module`.
 *
 * It can't compile WebAssembly while handling a request, or at all before the 2025-06-01
 * compatibility date. `@ubjs/wasm`'s own `open` does, for the function that logs a Rust panic's
 * message, so this makes the instance itself and hides the export that asks for that. A panic
 * still throws; only its message isn't logged. The verifier passes no callbacks to Rust, which
 * would need the same.
 */
import { UniffiNativeModule } from "@ubjs/wasm";

import torsoAttest from "./generated/wasm/torso_attest";
import nativeModule, {
  PLAYER_DEFINITIONS,
  setNativeModule,
} from "./generated/wasm/torso_attest-ffi";
import wasm from "./generated/wasm/torso_attest_ffi.wasm";
import * as glue from "./generated/wasm/torso_attest_ffi_bg.js";

export * from "./generated/wasm/torso_attest";

// `src` has no platform types (see `tsconfig.json`).
type Exports = Record<string, unknown>;
const { WebAssembly: Wasm } = globalThis as unknown as {
  WebAssembly: {
    Instance: new (module: unknown, imports: Record<string, Exports>) => { exports: Exports };
  };
};
// Private in its types, because `open` is the usual way in. The version is pinned.
const Player = UniffiNativeModule as unknown as new (instance: {
  exports: Exports;
}) => UniffiNativeModule;

// The module imports wasm-bindgen's glue (a dependency reaches wasm-bindgen), which needs the
// instance's exports before anything runs.
const instance = new Wasm.Instance(wasm, {
  "./torso_attest_ffi_bg.js": glue as unknown as Exports,
});
const setWasm = (glue as unknown as Exports)["__wbg_set_wasm"] as (e: Exports) => void;
setWasm(instance.exports);
(instance.exports["__wbindgen_start"] as () => void)();

const { __ubrn_set_panic_log: _, ...exports } = instance.exports;
setNativeModule(new Player({ exports }).registerSync(PLAYER_DEFINITIONS));
torsoAttest.initialize();

// Arguments lowered onto the JS heap, as in `ffi.ts`.
nativeModule().rustbuffer_alloc = (n: number) => new Uint8Array(n);
