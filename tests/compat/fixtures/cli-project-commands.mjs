import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

import {
  cliCheckAreas,
  observeCliChecks,
  observeCliGenerationMatrix,
} from "./cli-offline-matrix.mjs";
import { observePinnedGeneration } from "./cli-pinned-generate.mjs";
import { normalizeGeneratedSchema, schemaMatrixProviders } from "./cli-schema-matrix.mjs";

const published = new URL("../reference-server/node_modules/", import.meta.url);
const execute = promisify(execFile);

async function observeAdmin(project, database, run) {
  const email = "admin@example.test";
  const secondEmail = "second@example.test";
  const password = "fixture-admin-password123";
  const credential = ["--email", email, "--password", password];
  const missingPlugin = await run(["create-admin", ...credential, "--yes"]);
  const adminModule = new URL("better-auth/dist/plugins/admin/index.mjs", published).href;
  const betterAuth = new URL("better-auth/dist/index.mjs", published).href;
  await writeFile(
    join(project, "admin-auth.js"),
    `
import { auth as base } from "./auth.js";
import { betterAuth } from ${JSON.stringify(betterAuth)};
import { admin } from ${JSON.stringify(adminModule)};
export const auth = betterAuth({
  ...base.options,
  emailAndPassword: { enabled: true, requireEmailVerification: true },
  plugins: [admin()],
});
`,
  );
  const adminOptions = ["--config", "admin-auth.js"];
  const migration = await run(["migrate", ...adminOptions, "--yes"]);
  const create = (args) => run(["create-admin", ...adminOptions, ...args]);
  const invalidEmail = await create(["--email", "not-an-email", "--password", password, "--yes"]);
  const invalidData = await create([...credential, "--data", "{", "--yes"]);
  const invalidShape = await create([...credential, "--data", "[]", "--yes"]);
  const first = await create([
    ...credential,
    "--data",
    '{"emailVerified":true}',
    "--no-email-verified",
  ]);
  const refused = await create(["--email", secondEmail, "--password", password]);
  const duplicate = await create([...credential, "--yes"]);
  const second = await create([
    "--email",
    secondEmail.toUpperCase(),
    "--password",
    password,
    "--name",
    "Operations",
    "--role",
    "user",
    "--data",
    '{"image":"https://example.test/operations.png","emailVerified":false}',
    "--force",
  ]);
  const { auth } = await import(pathToFileURL(join(project, "admin-auth.js")).href);
  let signedInEmail;
  try {
    const signedIn = await auth.api.signInEmail({ body: { email: secondEmail, password } });
    signedInEmail = signedIn.user.email;
  } finally {
    auth.options.database.close();
  }
  const connection = new DatabaseSync(database, { readOnly: true });
  try {
    const users = connection
      .prepare('select id, name, email, role, emailVerified, image from "user" order by email')
      .all();
    const accounts = connection
      .prepare(
        `select "user".email, userId, accountId, providerId, password is not null as hasPassword
         from "account" left join "user" on "user".id = "account".userId order by "user".email`,
      )
      .all();
    const observedUser = (result, email) => {
      const displayedId = result.stdout.match(/^User ID: (.+)$/m)?.[1];
      return {
        ...result,
        stdout: displayedId ? result.stdout.replace(displayedId, "<stored user>") : result.stdout,
        displayedStoredUser:
          displayedId !== undefined &&
          users.find((user) => user.email === email)?.id === displayedId,
      };
    };
    return {
      missingPlugin,
      migration,
      invalidEmail,
      invalidData,
      invalidShape,
      first: observedUser(first, email),
      second: observedUser(second, secondEmail),
      refused,
      duplicate,
      signedInEmail,
      users: users.map(({ id: _id, ...user }) => user),
      accounts: accounts.map(({ userId, accountId, ...account }) => ({
        ...account,
        accountLinked: userId === accountId,
      })),
    };
  } finally {
    connection.close();
  }
}

async function observeProjectDiagnostics({ root, project, run, normalize }) {
  const projectManifest = join(project, "package.json");
  await symlink(
    fileURLToPath(new URL("better-auth", published)),
    join(project, "node_modules/better-auth"),
    "dir",
  );
  await writeFile(
    projectManifest,
    JSON.stringify({
      type: "module",
      dependencies: { "better-auth": "^1.0.0", react: "^19.0.0" },
      devDependencies: { "drizzle-orm": "^0.45.0", pg: "^8.0.0" },
    }),
  );
  await writeFile(
    join(project, "info-auth.js"),
    `
import { betterAuth } from "better-auth";
export const auth = betterAuth({
  baseURL: "http://localhost:3000",
  appName: "Alibi parity fixture",
  secret: "fixture-signing-secret-that-must-be-redacted",
  trustedOrigins: ["https://client.example.test"],
  logger: { disabled: true },
  plugins: [{ id: "diagnostic-probe", config: {
    serviceToken: "fixture-service-token-that-must-be-redacted",
    tokens: ["fixture-token-array-value"],
    privateKey: { pem: "fixture-key-value", version: 2, encrypted: true },
    callbackURL: "https://client.example.test/callback",
  } }],
});
`,
  );
  const info = async (config) => {
    const result = normalize(
      await run(root, ["info", "--cwd=project", "--config", config, "--json"]),
    );
    if (result.code !== 0) return { ...result, data: null };
    const { stdout, ...metadata } = result;
    const data = JSON.parse(stdout);
    if (!/^\d+(?:\.\d+)? GB$/.test(data.system.freeMemory)) {
      throw new Error("Expected available memory in gigabytes");
    }
    data.system.freeMemory = "<available memory>";
    return { ...metadata, data };
  };
  const configured = await info("info-auth.js");
  const missing = await info("missing-auth.js");
  await writeFile(projectManifest, "{ malformed");
  const malformed = normalize(await run(project, ["info", "--config", "info-auth.js", "--json"]));
  const diagnostic = malformed.stderr.split("\n").find((line) => line.startsWith("SyntaxError:"));
  return {
    configured,
    missing,
    malformed: { ...malformed, stderr: diagnostic ?? malformed.stderr },
  };
}

async function observeMcpConfiguration({ project, run, normalize }) {
  const mcp = async (...flags) => normalize(await run(project, ["mcp", ...flags]));
  const options = await mcp();
  const configurations = {};
  for (const [mode, filename, existing] of [
    ["--manual", "mcp.json", { existing: { url: "https://example.test/mcp" } }],
    ["--open-code", "opencode.json", { theme: "system", mcp: { existing: { type: "local" } } }],
  ]) {
    const path = join(project, filename);
    const created = await mcp(mode);
    const initial = JSON.parse(await readFile(path, "utf8"));
    await writeFile(path, JSON.stringify(existing));
    const merged = await mcp(mode);
    const afterMerge = JSON.parse(await readFile(path, "utf8"));
    const invalid = '{"invalid":';
    await writeFile(path, invalid);
    const refused = await mcp(mode);
    const retained = (await readFile(path, "utf8")) === invalid;
    configurations[filename] = { created, initial, merged, afterMerge, refused, retained };
  }
  return { options, configurations };
}

async function observeHelp({ project, run, normalize }) {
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
  return { version, help };
}

async function observeSqliteGeneration({ root, project, run, normalize }) {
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
          schema = normalizeGeneratedSchema(schema);
        }
        return { ...result, schema };
      }),
    );
  }
  return generation;
}

async function observeSqliteSetup({ root, project, database, run, normalize }) {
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
  const admin = await observeAdmin(project, database, async (args) =>
    normalize(await run(project, args)),
  );
  return { migration, repeated, tables, admin };
}

const areas = new Map([
  ["help", observeHelp],
  ["diagnostics", observeProjectDiagnostics],
  ["mcp-configuration", observeMcpConfiguration],
  ["sqlite-generation", observeSqliteGeneration],
  ["sqlite-setup", observeSqliteSetup],
  ["pinned-generate", ({ root, run }) => observePinnedGeneration(root, run)],
]);
for (const area of cliCheckAreas) {
  areas.set(area, ({ root, run }) => observeCliChecks(root, run, area));
}
for (const [generator, providers] of Object.entries(schemaMatrixProviders)) {
  for (const provider of providers) {
    areas.set(`schema-${generator}-${provider}`, ({ root, run, observeDirectSchemaMatrix }) =>
      observeCliGenerationMatrix(root, run, generator, provider, observeDirectSchemaMatrix),
    );
  }
}

export function isProjectCommandArea(area) {
  return areas.has(area);
}

export async function observeProjectCommands(area, run, observeDirectSchemaMatrix) {
  const observe = areas.get(area);
  if (!observe) throw new Error("Unknown CLI project command area");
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
    return await observe({ root, project, database, run, normalize, observeDirectSchemaMatrix });
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [executable, area] = process.argv.slice(2);
  if (!executable) throw new Error("Missing candidate CLI");
  const run = async (cwd, args, environment) => {
    try {
      return {
        code: 0,
        ...(await execute(executable, ["better-auth", ...args], {
          cwd,
          timeout: 10_000,
          env: {
            // The reference runner uses process.execPath directly.
            PATH: [dirname(process.execPath), process.env.PATH].join(delimiter),
            NO_COLOR: "1",
            BETTER_AUTH_TELEMETRY: "false",
            ...environment,
          },
        })),
      };
    } catch (error) {
      if (typeof error?.code !== "number") throw error;
      return { code: error.code, stdout: error.stdout, stderr: error.stderr };
    }
  };
  if (!isProjectCommandArea(area)) {
    console.error("Unknown CLI project command area");
    process.exit(2);
  }
  const result = await observeProjectCommands(area, run);
  process.stdout.write(JSON.stringify(result));
}
