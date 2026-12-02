import { defineConfig } from "vitest/config";

// Each test starts its own database (PGlite in-process, or one on TEST_DATABASE_URL), which can be
// slow when the files run side by side.
export default defineConfig({ test: { include: ["test/**/*.test.ts"], testTimeout: 60_000, hookTimeout: 60_000 } });
