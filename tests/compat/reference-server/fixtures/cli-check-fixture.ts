import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

import {
  isProjectCommandArea,
  observeProjectCommands,
} from "../../fixtures/cli-project-commands.mjs";
import { isConfigCheckArea, makeSchemaProjects } from "../../fixtures/cli-schema-project.mjs";
import { runPinnedCli, runProgram } from "./cli-runner.ts";

const betterAuth = new URL("../node_modules/better-auth/dist/index.mjs", import.meta.url);
const schema = new URL("../../../../crates/schema-registry/schema/sqlite.sql", import.meta.url);

export async function cliProjectCommandsFixture(area: string) {
  if (!isProjectCommandArea(area)) {
    return Response.json({ message: "Unknown CLI project command area" }, { status: 400 });
  }
  const program = fileURLToPath(new URL("../../fixtures/cli-schema-matrix.mjs", import.meta.url));
  return Response.json(
    await observeProjectCommands(
      area,
      runPinnedCli,
      async (root: string, generator: string, provider: string) => {
        const result = await runProgram(program, root, [generator, provider]);
        if (result.code !== 0) {
          throw new Error(`Pinned schema matrix exited ${result.code}: ${result.stderr}`);
        }
        return JSON.parse(result.stdout);
      },
    ),
  );
}

export async function cliConfigCheckFixture(area: string) {
  if (!isConfigCheckArea(area)) {
    return Response.json({ message: "Unknown CLI config check area" }, { status: 400 });
  }
  const root = await mkdtemp(join(tmpdir(), "better-auth-cli-config-"));
  try {
    const observations: Record<string, unknown> = {};
    for (const { name, args } of await makeSchemaProjects(root, area)) {
      const { code, stdout, stderr } = await runPinnedCli(root, ["check", ...args]);
      observations[name] = { code, stdout, stderr: stderr.replaceAll(root, "<workspace>") };
    }
    return Response.json(observations);
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

export async function cliCheckFixture() {
  const cwd = await mkdtemp(join(tmpdir(), "better-auth-cli-check-"));
  const file = join(cwd, "db.sqlite");
  const config = join(cwd, "auth.mjs");
  const database = new DatabaseSync(file);
  const check = async (...args: string[]) => {
    const { code, stdout, stderr } = await runPinnedCli(cwd, ["check", ...args]);
    return { code, stdout, stderr: stderr.replaceAll(cwd, "<workspace>") };
  };
  try {
    database.exec(await readFile(schema, "utf8"));
    await writeFile(
      config,
      `
import { DatabaseSync } from "node:sqlite";
import { betterAuth } from ${JSON.stringify(betterAuth.href)};
export default betterAuth({
  baseURL: "http://localhost:3000",
  secret: "cli-schema-test-synthetic-secret-42",
  database: new DatabaseSync(${JSON.stringify(file)}),
  advanced: { database: { validateSchema: false } },
  logger: { disabled: true }
});
`,
    );
    const missing = await check("--cwd", join(cwd, "missing"));
    const nonDirectory = await check("--cwd", file);
    const nonDirectoryParent = await check("--cwd", join(file, "child"));
    const lexicalParent = await check("--cwd", `${cwd}/missing/..`, "--config", config);
    const emptyCwd = await check("--cwd", "", "--config", config);
    const valid = await check("--cwd", cwd, "--config", config);
    const subcommand = await check("schema", "--cwd", cwd, "--config", config);
    database.exec('ALTER TABLE "user" DROP COLUMN "image"');
    const drift = await check("--cwd", cwd, "--config", config);
    return Response.json({
      missing,
      nonDirectory,
      nonDirectoryParent,
      lexicalParent,
      emptyCwd,
      valid,
      subcommand,
      drift,
    });
  } finally {
    database.close();
    await rm(cwd, { force: true, recursive: true });
  }
}
