import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

const published = new URL("../reference-server/node_modules/", import.meta.url);
const execute = promisify(execFile);
const instrumentedDateUpdate =
  /\.\$onUpdate\(\(\) => \{\s+(cov_[a-z0-9]+)\(\)\.f\[\d+\]\+\+;\s+\1\(\)\.s\[\d+\]\+\+;\s+return \/\* @__PURE__ \*\/ new Date\(\);\s+\}\)/g;

export async function observeProjectCommands(run) {
  const root = await mkdtemp(join(tmpdir(), "alibi-cli-project-"));
  const project = join(root, "project");
  const database = join(project, "storage.sqlite");
  try {
    const nodeModules = join(project, "node_modules");
    await mkdir(nodeModules, { recursive: true });
    await symlink(fileURLToPath(new URL("auth", published)), join(nodeModules, "auth"), "dir");
    await writeFile(join(project, "package.json"), '{"type":"module"}');
    await writeFile(
      join(project, "auth.js"),
      `import { DatabaseSync } from "node:sqlite";
import { betterAuth } from ${JSON.stringify(new URL("better-auth/dist/index.mjs", published).href)};
export const auth = betterAuth({
  baseURL: "http://localhost:3000",
  secret: "cli-project-fixture-secret-with-32-characters",
  database: new DatabaseSync(${JSON.stringify(database)}),
  logger: { disabled: true }
});
`,
    );
    const normalize = ({ code, stdout, stderr }) => ({
      code,
      stdout: stdout.replaceAll(root, "<workspace>"),
      stderr: stderr.replaceAll(root, "<workspace>"),
    });
    const version = normalize(await run(project, ["--version"]));
    const commands = [
      "ai",
      "create-admin",
      "generate",
      "info",
      "init",
      "login",
      "logout",
      "mcp",
      "migrate",
      "upgrade",
    ];
    const help = Object.fromEntries(
      await Promise.all(
        commands.map(async (name) => [name, normalize(await run(project, [name, "--help"]))]),
      ),
    );
    const generation = {};
    for (const [adapter, extension] of [
      ["drizzle", "ts"],
      ["prisma", "prisma"],
      ["kysely", "sql"],
    ]) {
      const options = ["--config", "auth.js", "--adapter", adapter, "--dialect", "sqlite"];
      generation[adapter] = await Promise.all(
        [
          { cwd: ["-ycproject"], output: `attached.${extension}` },
          { cwd: ["-yc", project], output: `separate.${extension}` },
          { cwd: ["--cwd=missing", "-yycproject"], output: `-c-output.${extension}` },
        ].map(async ({ cwd, output }) => {
          const result = normalize(
            await run(root, ["generate", ...cwd, ...options, "--output", output]),
          );
          let schema = result.code === 0 ? await readFile(join(project, output), "utf8") : null;
          if (adapter === "drizzle" && schema !== null) {
            // Drizzle serializes update callbacks into the schema, including the oracle's counters.
            schema = schema.replaceAll(
              instrumentedDateUpdate,
              ".$onUpdate(() => /* @__PURE__ */ new Date())",
            );
          }
          return { ...result, schema };
        }),
      );
    }
    const migration = normalize(await run(root, ["migrate", "--cwd", project, "--yes"]));
    const repeated = normalize(await run(root, ["migrate", `-c${project}`, "--yes"]));
    const connection = new DatabaseSync(database, { readOnly: true });
    let tables;
    try {
      tables = connection
        .prepare(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .all()
        .map(({ name }) => name);
    } finally {
      connection.close();
    }
    return { version, help, generation, migration, repeated, tables };
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const executable = process.argv[2];
  if (!executable) throw new Error("Missing candidate CLI");
  const result = await observeProjectCommands(async (cwd, args) => {
    try {
      return {
        code: 0,
        ...(await execute(executable, ["better-auth", ...args], {
          cwd,
          timeout: 10_000,
          env: { PATH: process.env.PATH, NO_COLOR: "1", BETTER_AUTH_TELEMETRY: "false" },
        })),
      };
    } catch (error) {
      if (typeof error?.code !== "number") throw error;
      return { code: error.code, stdout: error.stdout, stderr: error.stderr };
    }
  });
  process.stdout.write(JSON.stringify(result));
}
