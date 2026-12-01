import "./adapter-probe-coverage.mjs";
import { writeFile } from "node:fs/promises";

import { memoryAdapter } from "@better-auth/memory-adapter";
import { createTestSuite, testAdapter } from "@better-auth/test-utils/adapter";

const observations = {};
async function finish(mode, records) {
  observations[mode] = records;
  if (Object.keys(observations).length === 2) {
    await writeFile(process.env.ALIBI_ADAPTER_FIXTURE_RECEIPT, JSON.stringify(observations));
  }
}

{
  const database = { user: [], session: [], account: [], verification: [] };
  const records = [];
  const opts = (tag) => ({ trustedOrigins: [tag] });
  const pick = (options) => options.trustedOrigins ?? [];
  const suite = createTestSuite(
    "grouped",
    { defaultBetterAuthOptions: opts("default") },
    (helpers) => {
      const cb = (name) => async () => {
        records.push(["test", name, pick(helpers.getBetterAuthOptions())]);
      };
      return {
        first: cb("first"),
        "a-one": { migrateBetterAuth: opts("A"), test: cb("a-one") },
        "a-two": { migrateBetterAuth: opts("A"), test: cb("a-two") },
        disabled: { migrateBetterAuth: opts("Z"), test: cb("disabled") },
        "a-three": { migrateBetterAuth: opts("A"), test: cb("a-three") },
        b: { migrateBetterAuth: opts("B"), test: cb("b") },
        last: cb("last"),
      };
    },
  );
  const disabled = createTestSuite(
    "default disabled",
    { defaultBetterAuthOptions: opts("skip-default"), alwaysMigrate: true },
    (helpers) => ({
      skipped: async () => {
        records.push(["test", "skipped"]);
      },
      allowed: async () => {
        records.push(["test", "allowed", pick(helpers.getBetterAuthOptions())]);
      },
    }),
  );
  const tag = (suite) => async (helpers) => {
    await suite({
      ...helpers,
      onTestFinish: async (stats) => {
        const {
          totalGroups,
          averageTestsPerGroup,
          largestGroupSize,
          smallestGroupSize,
          groupsWithMultipleTests,
          totalTestsInGroups,
        } = stats.groupingStats;
        records.push([
          "stats",
          stats.suiteName,
          stats.testCount,
          stats.migrationCount,
          {
            totalGroups,
            averageTestsPerGroup,
            largestGroupSize,
            smallestGroupSize,
            groupsWithMultipleTests,
            totalTestsInGroups,
          },
        ]);
        return helpers.onTestFinish(stats);
      },
    });
  };
  const runner = await testAdapter({
    adapter: () => memoryAdapter(database),
    runMigrations: (options) => records.push(["migration", pick(options)]),
    overrideBetterAuthOptions: () => ({ appName: "override" }),
    additionalCleanups: () => records.push(["cleanup"]),
    tests: [
      tag(suite({ disableTests: { disabled: true } })),
      tag(disabled({ disableTests: { ALL: true, allowed: false } })),
    ],
    onFinish: () => finish("grouped", records),
  });
  runner.execute();
}

{
  const database = { user: [], session: [], account: [], verification: [] };
  const records = [];
  const pick = (options) => options.trustedOrigins ?? [];
  const opts = (...tags) => ({ trustedOrigins: tags });
  let counts = 0;
  const suite = createTestSuite(
    "manual",
    { defaultBetterAuthOptions: opts("D"), alwaysMigrate: true },
    (helpers) => ({
      first: async () => {
        records.push(["first", pick(helpers.getBetterAuthOptions())]);
        const result = await helpers.modifyBetterAuthOptions(opts("manual"), false);
        records.push(["manual", pick(result), pick(helpers.getBetterAuthOptions())]);
        await helpers.insertRandom("user");
        records.push(["created", database.user.length]);
      },
      "runtime skip": async ({ skip }) => {
        records.push(["second", pick(helpers.getBetterAuthOptions()), database.user.length]);
        await helpers.insertRandom("user");
        skip("intentional skip");
      },
      "after skip": {
        migrateBetterAuth: opts("A"),
        test: async () => {
          records.push(["after skip", pick(helpers.getBetterAuthOptions()), database.user.length]);
          await helpers.modifyBetterAuthOptions(undefined, true);
          records.push(["force", pick(helpers.getBetterAuthOptions())]);
        },
      },
      "after force": {
        migrateBetterAuth: opts("A"),
        test: async () => {
          records.push(["after force", pick(helpers.getBetterAuthOptions()), database.user.length]);
        },
      },
      "skipped last": async () => {
        records.push(["skipped last"]);
      },
    }),
  );
  const tag = (suite) => async (helpers) => {
    await suite({
      ...helpers,
      onTestFinish: async (stats) =>
        records.push([
          "stats",
          stats.testCount,
          stats.migrationCount,
          stats.groupingStats.totalGroups,
        ]),
    });
  };
  const runner = await testAdapter({
    adapter: () => memoryAdapter(database),
    runMigrations: (options) => records.push(["migration", pick(options)]),
    overrideBetterAuthOptions: () => opts("O"),
    additionalCleanups: () => {
      records.push(["cleanup", database.user.length]);
      if (++counts === 1) throw Error("intentional setup cleanup failure");
    },
    tests: [tag(suite({ disableTests: { "skipped last": true } }))],
    onFinish: () => finish("manual", records),
  });
  runner.execute();
}
