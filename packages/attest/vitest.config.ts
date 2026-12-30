import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // The verifier is WebAssembly, so Node runs exactly what servers ship.
    environment: "node",
    include: ["test/**/*.test.ts"],
  },
});
