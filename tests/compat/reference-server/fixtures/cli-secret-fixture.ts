import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runPinnedCli } from "./cli-runner.ts";

export async function cliSecretFixture() {
  const cwd = await mkdtemp(join(tmpdir(), "better-auth-cli-secret-"));
  try {
    const samples = [];
    for (let index = 0; index < 2; index++) {
      const result = await runPinnedCli(cwd, ["secret"]);
      if (result.code !== 0) throw new Error("Pinned secret command failed");
      samples.push(result);
    }
    return Response.json({
      formatted: samples.every(({ stdout }) => /^BETTER_AUTH_SECRET=[0-9a-f]{64}\n$/.test(stdout)),
      hint: samples.every(({ stderr }) => stderr === "Add the following to your .env file:\n"),
      unique: samples[0]!.stdout !== samples[1]!.stdout,
    });
  } finally {
    await rm(cwd, { force: true, recursive: true });
  }
}
