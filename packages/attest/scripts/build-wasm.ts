/**
 * Builds the verifier's WebAssembly and regenerates its TypeScript bindings into
 * `src/generated/wasm` (`ubrn build wasm2 --release`). The generated TypeScript is committed so the
 * package typechecks without Rust; the `.wasm` is built, not committed.
 *
 * Needs `wasm-bindgen` 0.2.130 on PATH (`cargo install wasm-bindgen-cli --version 0.2.130`).
 *
 *     node scripts/build-wasm.ts
 */
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const pkg = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ubrn = join(pkg, "node_modules", ".bin", "ubrn");
if (!existsSync(ubrn)) {
  throw new Error("uniffi-bindgen-react-native isn't installed: run pnpm install");
}
process.stdout.write("$ ubrn build wasm2 --config ubrn.config.yaml --release\n");
execFileSync(ubrn, ["build", "wasm2", "--config", "ubrn.config.yaml", "--release"], {
  cwd: pkg,
  stdio: "inherit",
  env: { ...process.env, RUST_BACKTRACE: "0" },
});
