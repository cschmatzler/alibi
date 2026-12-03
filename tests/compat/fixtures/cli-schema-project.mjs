import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath, pathToFileURL } from "node:url";

const modules = new URL("../reference-server/node_modules/", import.meta.url);
const liveSchema = new URL("../../../crates/schema-registry/schema/sqlite.sql", import.meta.url);

const from = (file) => JSON.stringify(new URL(file, modules).href);
const standardOptions = `
  baseURL: "http://localhost:3000",
  secret: "cli-schema-test-synthetic-secret-42",
  advanced: { database: { validateSchema: false } },
  logger: { disabled: true },
`;
const betterAuth = `import { betterAuth } from ${from("better-auth/dist/index.mjs")};`;
const sqlite = (database, body = "export default create();") => `
${betterAuth}
import { DatabaseSync } from "node:sqlite";
const create = () => betterAuth({ ${standardOptions} database: new DatabaseSync(${database}) });
${body}
`;

const discoveryBases = ["", "src", "app"];
const discoveryFolders = ["", "lib/server", "server/auth", "server", "auth", "lib", "utils"];
export const configLocations = discoveryBases.flatMap((base) =>
  discoveryFolders.map((folder) => join(base, folder, "auth.ts")),
);

const configCheckAreas = new Map([
  ...discoveryBases.map((base, baseIndex) => [
    `discovery-${base || "root"}`,
    discoveryFolders.map((_, index) => `discovery-${baseIndex * discoveryFolders.length + index}`),
  ]),
  [
    "explicit-paths",
    [
      "missing-explicit",
      "extensionless",
      "caller-relative-config",
      "caller-relative-conflict",
      "extension-order",
      "directory-index",
      "hidden-explicit",
      "empty-explicit",
    ],
  ],
  [
    "c12-paths",
    [
      "caller-relative-conflict-c12",
      "extension-order-c12",
      "directory-index-c12",
      "hidden-explicit-c12",
    ],
  ],
  [
    "discovery-fallbacks",
    ["no-config", "empty-discovery", "invalid-first", "load-error", "hidden-config"],
  ],
  ["dotenv", ["dotenv", "dotenv-expansion"]],
  ["project-modules", ["referenced-alias", "jsx", "sveltekit", "workers", "vite-assets"]],
  [
    "adapter-checks",
    [
      "json-context",
      "drizzle",
      "drizzle-drift",
      "prisma",
      "prisma-drift",
      "unchecked",
      "driver-error",
    ],
  ],
]);

export function isConfigCheckArea(area) {
  return configCheckAreas.has(area);
}

export async function makeSchemaProjects(root, area) {
  if (area !== undefined && !isConfigCheckArea(area)) {
    throw new Error("Unknown CLI config check area");
  }
  const selected = area === undefined ? null : new Set(configCheckAreas.get(area));
  const file = join(root, "schema.sqlite");
  const database = new DatabaseSync(file);
  let tables;
  try {
    database.exec(await readFile(liveSchema, "utf8"));
    tables = Object.fromEntries(
      ["user", "account", "session", "verification"].map((table) => [
        table,
        database
          .prepare(`SELECT name FROM pragma_table_info('${table}')`)
          .all()
          .map(({ name }) => name),
      ]),
    );
  } finally {
    database.close();
  }

  const receipts = [];
  async function create(project, files, { config, cwd, schema, dependencies } = {}) {
    if (selected && !selected.has(project)) return;
    const directory = join(root, project);
    await mkdir(directory, { recursive: true });
    if (dependencies) {
      const dependenciesPath = join(directory, "node_modules");
      await mkdir(dependenciesPath);
      await symlink(fileURLToPath(new URL("auth", modules)), join(dependenciesPath, "auth"), "dir");
      await symlink(
        fileURLToPath(new URL("../client-tests/node_modules/react", import.meta.url)),
        join(dependenciesPath, "react"),
        "dir",
      );
    }
    for (const [location, contents] of Object.entries(files)) {
      const path = join(directory, location);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, contents);
    }
    receipts.push({
      name: project,
      args: [
        ...(schema ? ["schema"] : []),
        "--cwd",
        cwd ?? directory,
        ...(config === undefined ? [] : ["--config", config]),
      ],
    });
  }

  const sqliteFile = JSON.stringify(file);
  for (const [index, path] of configLocations.entries()) {
    const exportStatements = [
      "export default create();",
      "const name: string = 'auth'; export const auth = create();",
      "export default { auth: create() };",
    ];
    await create(`discovery-${index}`, { [path]: sqlite(sqliteFile, exportStatements[index % 3]) });
  }
  await create("no-config", {});
  await create("missing-explicit", {}, { config: "missing.ts" });
  await create(
    "extensionless",
    { "config/schema.mts": sqlite(sqliteFile) },
    {
      config: "config/schema",
      schema: true,
    },
  );
  await create(
    "caller-relative-config",
    { "selected.mts": sqlite(sqliteFile), "app/.keep": "" },
    {
      config: "caller-relative-config/selected.mts",
      cwd: join(root, "caller-relative-config/app"),
    },
  );
  for (const dependencies of [false, true]) {
    const suffix = dependencies ? "-c12" : "";
    const project = `caller-relative-conflict${suffix}`;
    await create(
      project,
      {
        "selected.mjs": 'throw new Error("Caller-relative file lost to the project file");',
        [`app/${project}/selected.mjs`]: sqlite(sqliteFile),
      },
      {
        config: `${project}/selected.mjs`,
        cwd: join(root, project, "app"),
        dependencies,
      },
    );
    await create(
      `extension-order${suffix}`,
      {
        "config/selected.js": sqlite(sqliteFile),
        "config/selected.ts": 'throw new Error("The JavaScript configuration takes precedence");',
      },
      { config: "config/selected", dependencies },
    );
    await create(
      `directory-index${suffix}`,
      { "config/index.mjs": sqlite(sqliteFile) },
      { config: "config", dependencies },
    );
    await create(
      `hidden-explicit${suffix}`,
      { ".config/selected.mjs": sqlite(sqliteFile) },
      { config: "selected", dependencies },
    );
  }
  await create(
    "json-context",
    {
      "selected.json": JSON.stringify({
        options: {},
        $context: { adapter: { id: "fixture-json" } },
      }),
    },
    { config: "selected" },
  );
  await create("empty-explicit", { "auth.ts": sqlite(sqliteFile) }, { config: "" });
  await create("empty-discovery", { "auth.ts": "export {};", "src/auth.ts": sqlite(sqliteFile) });
  await create("invalid-first", {
    "auth.ts": "export default { wrong: true };",
    "src/auth.ts": sqlite(sqliteFile),
  });
  await create("load-error", { "auth.ts": "throw new Error('fixture loader message');" });
  await create("dotenv", {
    "auth.ts": sqlite("process.env.COMPAT_SCHEMA_SQLITE"),
    ".env": `COMPAT_SCHEMA_SQLITE=${JSON.stringify(join(root, "wrong.sqlite"))}\n`,
    ".env.local": `COMPAT_SCHEMA_SQLITE=${sqliteFile}\n`,
  });
  await create(
    "referenced-alias",
    {
      "auth.ts": 'export { auth } from "@schema/pinned/connection";',
      "settings/connection.ts": sqlite(sqliteFile, "export const auth = create();"),
      "tsconfig.json": '{"files":[],"references":[{"path":"settings"}]}',
      "settings/tsconfig.json":
        '{ "compilerOptions": { "paths": { "@schema/*/connection": ["./connection.ts"], "@schema/pinned/*": ["./*"] } } }',
    },
    { dependencies: true },
  );
  await create(
    "jsx",
    {
      "auth.tsx": sqlite(
        sqliteFile,
        "const element = <div />; export default element && create();",
      ),
    },
    { dependencies: true },
  );
  await create(
    "sveltekit",
    {
      ".env": `COMPAT_SCHEMA_SQLITE=${sqliteFile}\nPUBLIC_COMPAT_SCHEMA_LABEL=sveltekit\n`,
      "src/auth.ts": `
import { env as privateEnv } from '$env/dynamic/private';
import { env as publicEnv } from '$env/dynamic/public';
import { PUBLIC_COMPAT_SCHEMA_LABEL } from '$env/static/public';
import { COMPAT_SCHEMA_SQLITE } from '$env/static/private';
import { browser } from '$app/env';
import { getRequestEvent } from '$app/server';
import { base } from '$app/paths';
if (browser || base !== '' || typeof getRequestEvent !== 'function' || publicEnv.COMPAT_SCHEMA_SQLITE ||
    publicEnv.PUBLIC_COMPAT_SCHEMA_LABEL !== 'sveltekit' || PUBLIC_COMPAT_SCHEMA_LABEL !== 'sveltekit' ||
    COMPAT_SCHEMA_SQLITE !== privateEnv.COMPAT_SCHEMA_SQLITE) throw new Error('Invalid virtual modules');
${sqlite("privateEnv.COMPAT_SCHEMA_SQLITE")}
`,
    },
    { dependencies: true },
  );
  await create(
    "workers",
    {
      "auth.ts": `
import { env, RpcTarget, DurableObject, WorkerEntrypoint, waitUntil } from 'cloudflare:workers';
class Binding extends DurableObject {}
if (typeof new Binding({}, {}).ctx !== 'object' || !(new RpcTarget()) || !(new WorkerEntrypoint()) ||
    String(env.TEST.get()) !== 'env.TEST.get()' || typeof waitUntil !== 'function') throw new Error('Invalid Workers stubs');
${sqlite(sqliteFile)}
`,
    },
    { dependencies: true },
  );
  const assetImports = `
import logo from './logo.svg';
import styles from './styles.module.css';
import './global.css';
import Worker from './worker.ts?worker';
import workerUrl from './worker.ts?worker&url';
import raw from './content.txt?raw';
import init from './placeholder.wasm?init';
if (logo !== '' || styles.item !== 'item' || raw !== '' || workerUrl !== '' || typeof Worker !== 'function' ||
    typeof (await init()).exports !== 'object') throw new Error('Invalid Vite stubs');
`;
  await create(
    "vite-assets",
    { "auth.ts": assetImports + sqlite(sqliteFile) },
    { dependencies: true },
  );

  await create("hidden-config", { ".config/auth.ts": sqlite(sqliteFile) });
  await create("dotenv-expansion", {
    "auth.ts": sqlite(
      "process.env.COMPAT_SCHEMA_SQLITE",
      `
if (process.env.COMPAT_SCHEMA_COLON !== "fallback" || process.env.COMPAT_SCHEMA_NO_COLON !== "" ||
    process.env.COMPAT_SCHEMA_LITERAL !== "$COMPAT_SCHEMA_ROOT" || process.env._COMPAT_SCHEMA_HIDDEN !== undefined) {
  throw new Error("Invalid environment interpolation");
}
export default create();`,
    ),
    ".env": [
      'COMPAT_SCHEMA_ROOT="invalid-directory"',
      "COMPAT_SCHEMA_SQLITE=${COMPAT_MISSING:-${COMPAT_SCHEMA_ROOT}/schema.sqlite}",
      "COMPAT_SCHEMA_EMPTY=",
      "COMPAT_SCHEMA_COLON=${COMPAT_SCHEMA_EMPTY:-fallback}",
      "COMPAT_SCHEMA_NO_COLON=${COMPAT_SCHEMA_EMPTY-fallback}",
      "COMPAT_SCHEMA_LITERAL=\\$COMPAT_SCHEMA_ROOT",
      "_COMPAT_SCHEMA_HIDDEN=yes",
    ].join("\n"),
    ".env.local": `COMPAT_SCHEMA_ROOT=${JSON.stringify(root)}\n`,
  });

  const brokenTables = { ...tables, user: tables.user.filter((column) => column !== "image") };
  const adapters = {
    drizzle: (schema) => `
${betterAuth}
import { drizzleAdapter } from ${from("@better-auth/drizzle-adapter/dist/index.mjs")};
import { sqliteTable, text } from ${JSON.stringify(import.meta.resolve("../reference-server/node_modules/drizzle-orm/sqlite-core/index.js"))};
const schema = Object.fromEntries(Object.entries(${JSON.stringify(schema)}).map(([table, columns]) => [
  table, sqliteTable(table, Object.fromEntries(columns.map((name) => [name, text(name)]))),
]));
export const auth = betterAuth({ ${standardOptions} database: drizzleAdapter({}, { provider: "sqlite", schema }) });
`,
    prisma: (schema) => `
${betterAuth}
import { prismaAdapter } from ${from("@better-auth/prisma-adapter/dist/index.mjs")};
const models = Object.fromEntries(Object.entries(${JSON.stringify(schema)}).map(([table, columns]) => [
  table[0].toUpperCase() + table.slice(1), { fields: columns.map((name) => ({ name, kind: "scalar" })) },
]));
export const auth = betterAuth({ ${standardOptions} database: prismaAdapter({ _runtimeDataModel: { models } }, { provider: "sqlite" }) });
`,
  };
  for (const [name, configure] of Object.entries(adapters)) {
    await create(name, { "auth.ts": configure(tables) });
    await create(`${name}-drift`, { "auth.ts": configure(brokenTables) });
  }
  await create("unchecked", {
    "auth.ts": `
${betterAuth}
import { memoryAdapter } from ${from("@better-auth/memory-adapter/dist/index.mjs")};
export const auth = betterAuth({ ${standardOptions} database: memoryAdapter({}) });
`,
  });
  await create("driver-error", {
    "auth.ts": `
export const auth = {
  options: {},
  $context: Promise.resolve({
    adapter: { id: "kysely" },
    explicitSchemaCheck: async () => {
      const error = new Error("postgres://fixture-user:fixture-password@example.test/database");
      error.code = "ECONNREFUSED";
      throw error;
    },
  }),
};
`,
  });
  return receipts;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [root, area] = process.argv.slice(2);
  if (area !== undefined && !isConfigCheckArea(area)) {
    console.error("Unknown CLI config check area");
    process.exit(2);
  }
  process.stdout.write(JSON.stringify(await makeSchemaProjects(root, area)));
}
