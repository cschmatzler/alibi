import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect, test } from "vitest";

import { CLIENT_ROOT, digest, upstreamPin } from "../support/assurance/common";
import {
  mergeBaselineShards,
  readSuiteShards,
  runSuite,
  suiteShardDirectory,
} from "../support/assurance/processes";

test("exact scenario shards accept genuine empty shards and require the complete union on reload", async () => {
  const fixtures = await mkdtemp(join(CLIENT_ROOT, "harness", "scenario-selection-"));
  const directory = await mkdtemp(join(tmpdir(), "alibi-scenario-shards-"));
  try {
    const paths = await Promise.all(
      ["alpha", "beta", "excluded"].map(async (name) => {
        const path = join(fixtures, name + ".test.ts");
        await writeFile(
          path,
          `
          import { appendFileSync } from "node:fs";
          import { test } from "vitest";
          const name = ${JSON.stringify(name)};
          if (name === "excluded" && process.env.FAIL_SCENARIO_SHARD) throw Error("load failed");
          const selected = JSON.parse(process.env.COMPAT_ASSURANCE_SCENARIOS);
          if (selected.includes(name)) {
            const record = (event) => appendFileSync(process.env.COMPAT_ASSURANCE_EVENTS,
              JSON.stringify({ ...event, name, runId: process.env.COMPAT_ASSURANCE_RUN_ID }) + "\\n");
            record({ event: "registered" });
            test(name, () => record({ event: "finished", status: "passed", coverage: {} }));
          } else {
            test.skip(name, () => {});
          }
        `,
        );
        return path;
      }),
    );
    const fixture = { url: "http://localhost", inventoryPath: "", stop: async () => {} };
    const selectedScenarios = ["alpha", "beta"];
    const run = (index: number, fail = false) =>
      runSuite({
        directory: fail ? join(directory, "failed") : suiteShardDirectory(directory, index, 4),
        runId: "selected-run",
        inventory: {
          schemaVersion: 1,
          version: upstreamPin.version,
          commit: upstreamPin.commit,
          digest: "inventory",
          sources: [],
          surfaces: [],
          mutations: [],
        },
        left: fixture,
        right: fixture,
        paths,
        shard: `${index + 1}/4`,
        env: {
          COMPAT_ASSURANCE_SCENARIOS: JSON.stringify(["beta", "alpha"]),
          FAIL_SCENARIO_SHARD: fail ? "1" : undefined,
        },
        timeoutMs: 20_000,
      });
    const [first, ...rest] = await Promise.all([0, 1, 2, 3].map((index) => run(index)));
    const shards = [first!, ...rest];
    const merged = mergeBaselineShards(first!, rest);
    expect(merged).toMatchObject({ complete: true, code: 0, selectedScenarios });
    expect([...merged.registered].sort()).toEqual(selectedScenarios);
    expect(shards.filter(({ registered }) => registered.length === 0)).toHaveLength(2);
    expect(shards.every((shard) => shard.complete && shard.code === 0)).toBe(true);
    expect(await readSuiteShards(directory, 4)).toMatchObject({
      complete: true,
      registered: merged.registered,
      selectedScenarios,
    });

    const emptyWithFile = shards.findIndex(
      ({ registered }, index) => !registered.length && index < 3,
    );
    expect(emptyWithFile).toBeGreaterThanOrEqual(0);
    const failed = await run(emptyWithFile, true);
    expect(failed.code).not.toBe(0);
    expect(failed.errors).toContain("Runner failed outside recorded compatibility scenarios");

    // Change the event bytes and their digest together to exercise selection
    // validation independently of journal integrity checks.
    const emptyDirectory = suiteShardDirectory(directory, 3, 4);
    const receiptPath = join(emptyDirectory, "suite.json");
    const journalPath = join(emptyDirectory, "events.jsonl");
    const receipt = JSON.parse(await readFile(receiptPath, "utf8"));
    for (const [name, error] of [
      ["excluded", "Unrequested compatibility scenarios"],
      ["alpha", "registered in multiple"],
    ]) {
      const journal =
        [
          { event: "registered", runId: receipt.runId, name },
          { event: "finished", runId: receipt.runId, name, status: "passed", coverage: {} },
        ]
          .map((event) => JSON.stringify(event))
          .join("\n") + "\n";
      await writeFile(journalPath, journal);
      await writeFile(receiptPath, JSON.stringify({ ...receipt, journalDigest: digest(journal) }));
      const invalid = await readSuiteShards(directory, 4);
      expect(invalid.complete).toBe(false);
      expect(invalid.errors.join("\n")).toContain(error);
    }

    await writeFile(journalPath, "");
    await writeFile(receiptPath, JSON.stringify({ ...receipt, selectedScenarios: ["alpha"] }));
    const mismatch = await readSuiteShards(directory, 4);
    expect(mismatch.complete).toBe(false);
    expect(mismatch.errors).toContain("Baseline shards have different exact scenario selections");

    const missingIndex = shards.findIndex(({ registered }) => registered.includes("beta"));
    const missingDirectory = suiteShardDirectory(directory, missingIndex, 4);
    const missingReceipt = join(missingDirectory, "suite.json");
    const metadata = JSON.parse(await readFile(missingReceipt, "utf8"));
    await writeFile(receiptPath, JSON.stringify(receipt));
    await writeFile(join(missingDirectory, "events.jsonl"), "");
    await writeFile(missingReceipt, JSON.stringify({ ...metadata, journalDigest: digest("") }));
    const missing = await readSuiteShards(directory, 4);
    expect(missing.complete).toBe(false);
    expect(missing.errors).toContain("Missing requested compatibility scenarios: beta");
  } finally {
    await Promise.all([
      rm(fixtures, { recursive: true, force: true }),
      rm(directory, { recursive: true, force: true }),
    ]);
  }
});
