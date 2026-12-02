import { defineConfig } from "vitest/config";

import { AssuranceSequencer } from "./support/assurance/sequencer.ts";

export default defineConfig({
  test: {
    include: [
      "harness/**/*.test.ts",
      "tests/**/*.test.ts",
      "browser/**/*.test.ts",
      "environment/**/*.test.ts",
      "process-proofs/**/*.test.ts",
    ],
    // Fixtures and comparison windows are process-owned, not safe to share
    // between concurrent files or scenarios.
    fileParallelism: false,
    ...(process.env.COMPAT_ASSURANCE_WEIGHTED_SHARDS === "1" && {
      sequence: { sequencer: AssuranceSequencer },
    }),
    maxWorkers: 1,
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
