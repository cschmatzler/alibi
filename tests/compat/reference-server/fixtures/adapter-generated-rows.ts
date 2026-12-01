import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { runVitestProbe } from "./cli-runner";

export function adapterGeneratedRowsFixture() {
  return runAdapterProbe("adapter-fixture-probe");
}

export function adapterSuiteFixture() {
  return runAdapterProbe("adapter-suite-probe");
}

export function adapterTransactionsFixture() {
  return runAdapterProbe("adapter-transactions-probe");
}

export function adapterCaseInsensitiveFixture() {
  return runAdapterProbe("adapter-case-insensitive-probe");
}

export function adapterBundledMemoryFixture() {
  return runAdapterProbe("adapter-bundled-memory-probe");
}

async function runAdapterProbe(file: string) {
  const directory = await mkdtemp(join(tmpdir(), "alibi-adapter-probe-"));
  const receipt = join(directory, "observations.json");
  try {
    const result = await runVitestProbe(
      fileURLToPath(new URL("..", import.meta.url)),
      directory,
      `fixtures/${file}.test.mjs`,
      receipt,
    );
    if (result.code !== 0) {
      throw new Error(
        `The pinned adapter fixture runner failed\n${result.stdout}\n${result.stderr}`,
      );
    }
    return Response.json(JSON.parse(await readFile(receipt, "utf8")));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}
