import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { collectCliExit } from "./cli-runner";

const execute = promisify(execFile);

export async function adapterGeneratedRowsFixture() {
  const directory = await mkdtemp(join(tmpdir(), "alibi-adapter-generated-rows-"));
  const receipt = join(directory, "observations.json");
  const vitest = fileURLToPath(new URL("../node_modules/vitest/vitest.mjs", import.meta.url));
  try {
    const result = await collectCliExit(
      execute(
        process.execPath,
        [vitest, "run", "--no-file-parallelism", "fixtures/adapter-fixture-probe.test.mjs"],
        {
          cwd: fileURLToPath(new URL("..", import.meta.url)),
          env: { PATH: process.env.PATH, NO_COLOR: "1", ALIBI_ADAPTER_FIXTURE_RECEIPT: receipt },
          timeout: 25_000,
        },
      ),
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
