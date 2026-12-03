import { observeCliInfo } from "../../fixtures/cli-info.mjs";
import { runPinnedCli } from "./cli-runner.ts";

export async function cliInfoFixture(name: string | null) {
  const receipt = await observeCliInfo(
    name,
    (project: string, args: string[], path: string, environment: Record<string, string>) =>
      runPinnedCli(project, args, { ...environment, PATH: path }),
  );
  return Response.json(receipt, { status: receipt === null ? 404 : 200 });
}
