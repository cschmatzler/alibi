import "./adapter-probe-coverage.mjs";
import { writeFile } from "node:fs/promises";

import { memoryAdapter } from "@better-auth/memory-adapter";
import { testAdapter, transactionsTestSuite } from "@better-auth/test-utils/adapter";

const observations = {};
for (const enabled of [true, false]) {
  const database = { user: [], session: [], account: [], verification: [] };
  const events = [];
  let sequence = 0;
  const runner = await testAdapter({
    adapter: () => (options) => {
      const adapter = memoryAdapter(database)(options);
      if (enabled) return adapter;
      return {
        ...adapter,
        options: {
          ...adapter.options,
          adapterConfig: { ...adapter.options.adapterConfig, transaction: false },
        },
      };
    },
    runMigrations: () => events.push(["migration"]),
    tests: [transactionsTestSuite()],
    customIdGenerator: () => {
      const id = `fixture-${++sequence}`;
      events.push(["generate", id]);
      return id;
    },
    additionalCleanups: () => events.push(["cleanup", database.user.length]),
    onFinish: async () => {
      observations[enabled ? "enabled" : "disabled"] = events;
      if (Object.keys(observations).length === 2) {
        await writeFile(process.env.ALIBI_ADAPTER_FIXTURE_RECEIPT, JSON.stringify(observations));
      }
    },
  });
  runner.execute();
}
