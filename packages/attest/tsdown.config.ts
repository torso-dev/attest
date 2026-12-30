import { fileURLToPath, URL } from "node:url";

import { defineConfig, type UserConfig } from "tsdown";

const shared: UserConfig = {
  format: "esm",
  platform: "neutral",
  // ES2022 for top-level await, which opens the WebAssembly verifier before the API is used.
  target: "es2022",
  sourcemap: true,
};

// React Native reads `src` (its entry is index.native.ts, the Turbo Module); these builds are the
// web client (always unsupported) and the server verifier.
export default defineConfig([
  // The web and Node.
  {
    ...shared,
    entry: ["src/index.ts", "src/server.ts"],
    external: [/^@ubjs\//, "react-native"],
    unbundle: true,
    dts: true,
    // `ffi.js` opens `./generated/wasm/torso_attest_ffi.wasm` relative to itself.
    copy: [{ from: "src/generated/wasm/torso_attest_ffi.wasm", to: "dist/generated/wasm" }],
  },
  // Cloudflare Workers: one file, with `ffi.workerd.ts` as `./ffi`. It imports the same `.wasm`.
  {
    ...shared,
    entry: { "server.workerd": "src/server.ts" },
    external: [/^@ubjs\//, /\.wasm$/],
    dts: false,
    // The build above has just written to `dist`.
    clean: false,
    plugins: [
      {
        name: "ffi-workerd",
        resolveId: (id) =>
          id === "./ffi" ? fileURLToPath(new URL("src/ffi.workerd.ts", import.meta.url)) : null,
      },
    ],
  },
]);
