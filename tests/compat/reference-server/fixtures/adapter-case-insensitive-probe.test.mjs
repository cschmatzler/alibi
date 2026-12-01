import "./adapter-probe-coverage.mjs";
import { writeFile } from "node:fs/promises";

import { memoryAdapter } from "@better-auth/memory-adapter";
import { caseInsensitiveTestSuite, testAdapter } from "@better-auth/test-utils/adapter";

const database = { user: [], session: [], account: [], verification: [] };
const observations = { generated: [], cleanups: [], migrations: 0 };
const verify = caseInsensitiveTestSuite();
const runner = await testAdapter({
  adapter: () => memoryAdapter(database),
  runMigrations: () => observations.migrations++,
  additionalCleanups: () => observations.cleanups.push(database.user.length),
  customIdGenerator: () => {
    const id = `fixture-${observations.generated.length + 1}`;
    observations.generated.push(id);
    return id;
  },
  tests: [
    async (helpers) =>
      verify({
        ...helpers,
        onTestFinish: async (stats) => {
          const { testCount, migrationCount, groupingStats } = stats;
          observations.stats = {
            cases: testCount,
            migrations: migrationCount,
            groups: groupingStats.totalGroups,
          };
          return helpers.onTestFinish(stats);
        },
      }),
  ],
  onFinish: async () => {
    observations.remaining = database.user.length;
    await writeFile(process.env.ALIBI_ADAPTER_FIXTURE_RECEIPT, JSON.stringify(observations));
  },
});
runner.execute();
