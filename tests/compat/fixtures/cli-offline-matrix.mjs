import { createHash } from "node:crypto";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

import {
  normalizeGeneratedSchema,
  observeCliSchemaMatrix,
  schemaMatrixCaseName,
} from "./cli-schema-matrix.mjs";

const entrypointCases = new Set([
  "prisma-mysql-serial-custom",
  "drizzle-mysql-serial-custom",
  "drizzle-pg-uuid-custom",
  "prisma-postgresql-uuid-custom",
  "drizzle-pg-serial-core",
  "drizzle-sqlite-serial-custom",
]);
const selectedCase = (input) => entrypointCases.has(schemaMatrixCaseName(input));
const environment = { CI: "1", NODE_ENV: "test", BETTER_AUTH_TELEMETRY_DISABLED: "true" };
const instrumentedAuthFrame =
  /^([ \t]+at )(?:(.+?) \()?(file:\/\/)?(\/[^\n]*\/node_modules\/auth\/dist\/index\.mjs):\d+:\d+(\)?)$/gm;

function normalizeOutput(text, root) {
  return text
    .replaceAll(root, "<workspace>")
    .replace(/("freeMemory": "|freeMemory: )\d+\.\d+ GB/g, "$1<free memory>")
    .replace(
      /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z(?= (?:WARN|ERROR) \[Better Auth\])/gm,
      "<time>",
    );
}

function commandResult({ code, stdout, stderr }, root, name) {
  const diagnostic = normalizeOutput(stderr, root);
  const instrumentedStack =
    name === "generate/unknown-adapter" || name === "generate/missing-drizzle-provider";
  return {
    code,
    stdout: normalizeOutput(stdout, root),
    // Coverage source maps render bundle paths without file:// and attribute
    // the Drizzle generator frame to its caller's local alias.
    stderr: instrumentedStack
      ? diagnostic.replace(instrumentedAuthFrame, (_, at, frame, uri, path, close) => {
          const label =
            !uri && frame === "generator" && name === "generate/missing-drizzle-provider"
              ? "generateDrizzleSchema"
              : frame;
          return `${at}${label ? `${label} (` : ""}file://${path}:<location>${close}`;
        })
      : diagnostic,
  };
}

function schemaDigest(text) {
  return createHash("sha256").update(text).digest("hex");
}

export async function observeCliGenerationMatrix(
  root,
  run,
  generator,
  provider,
  observeDirectSchemaMatrix,
) {
  const select = (row) => row.generator === generator && row.provider === provider;
  const commands = new Map();
  const entrypoint = await observeCliSchemaMatrix(
    join(root, "entrypoint"),
    async (directory, args) => {
      const result = await run(directory, args, environment);
      const name = basename(directory);
      if (entrypointCases.has(name)) {
        const previous = commands.get(name) ?? [];
        previous.push(commandResult(result, root));
        commands.set(name, previous);
      }
      return result;
    },
    observeDirectSchemaMatrix ? (row) => select(row) && selectedCase(row) : select,
  );
  const schemaMatrix = observeDirectSchemaMatrix
    ? await observeDirectSchemaMatrix(root, generator, provider)
    : entrypoint;
  const generation = entrypoint.filter(selectedCase).map((row) => {
    const name = schemaMatrixCaseName(row);
    return {
      name,
      commands: commands.get(name),
      schema: schemaDigest(row.schema),
      regenerated: schemaDigest(row.regenerated),
    };
  });

  return { schemaMatrix, generation };
}

const checkCategories = {
  "offline-prisma": ["prisma"],
  "offline-drizzle": ["drizzle"],
  "offline-schema-commands": ["generate", "migrate"],
  "offline-project-info": ["info", "init"],
};

export const cliCheckAreas = Object.keys(checkCategories);

export async function observeCliChecks(root, run, area) {
  const categories = checkCategories[area];
  const selected = cases.filter(({ name }) =>
    categories.some((category) => name.startsWith(`${category}/`)),
  );
  const modules = join(root, "offline-cli", "node_modules");
  await mkdir(modules, { recursive: true });
  const auth = new URL("../reference-server/node_modules/auth", import.meta.url);
  await symlink(fileURLToPath(auth), join(modules, "auth"), "dir");

  const checks = [];
  for (let index = 0; index < selected.length; index += 4) {
    checks.push(
      ...(await Promise.all(
        selected.slice(index, index + 4).map((row) => observe(root, row, run)),
      )),
    );
  }
  return checks;
}

const sqliteOptions = `import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
export const options = { baseURL:"http://localhost:3000", secret:"ordinary-offline-cli-fixture-token",
  advanced:{database:{validateSchema:false}}, logger:{disabled:true}, telemetry:{enabled:false},
  database: new DatabaseSync("project.sqlite"),
};
export default { options };`;
const fakeAdapter = (kind, provider, extra = "") => `
const options = { secret:"ordinary-offline-cli-fixture-token", logger:{disabled:true}, telemetry:{enabled:false},
  database: () => ({ id:${JSON.stringify(kind)}, options:{provider:${JSON.stringify(provider)}}, transaction: async callback=>callback() }),
  ${extra}
};
export default { options };`;
const compound = `plugins:[{id:"directory",schema:{
  directoryUser:{modelName:"directory_user",fields:{
    connectionId:{type:"string",fieldName:"connection_id"},
    externalId:{type:"string",fieldName:"external_id"},
    provisioningStatus:{type:"string",fieldName:"provisioning_status"},
  },indexes:[
    {fields:["connectionId","externalId"],unique:true},
    {fields:["connectionId","provisioningStatus"]},
  ]},
  frozen:{modelName:"frozen",disableMigrations:true,fields:{name:{type:"string"}}},
}}],`;
const prisma = (body, provider = "mysql") => `
generator client {
  provider = "prisma-client-js"
}
datasource db {
  provider = "${provider}"
  url = env("DATABASE_URL")
}
${body}
`;
const directoryModel = (index = "", additionalField = "") => `
model Directory_user {
  id String @id
  connection_id String @db.Text
  external_id String @db.Text
  provisioning_status String @db.Text
  ${additionalField}
  ${index}
  @@map("directory_user")
}
`;
const userTable = `CREATE TABLE "user" ("id" text primary key not null, "name" text not null, "email" text not null unique, "emailVerified" integer not null, "image" text, "createdAt" date not null, "updatedAt" date not null)`;
const accountTable = `CREATE TABLE "account" ("id" text primary key not null, "accountId" text not null, "providerId" text not null, "userId" text not null references "user" ("id") on delete cascade, "createdAt" date not null, "updatedAt" date not null)`;
const populated = [
  userTable,
  accountTable,
  `INSERT INTO "user" VALUES ('u1','Ada','ada@example.test',1,NULL,'2020-01-01','2020-01-01')`,
  `INSERT INTO "account" VALUES ('a1','account','google','u1','2020-01-01','2020-01-01')`,
].join(";");
const infoConfig = `export default {options:{
  appName:"Matrix fixture", database:{url:"fixture://local",authToken:"synthetic"}, baseURL:"http://localhost:3000",
  trustedOrigins:[], secondaryStorage:{}, plugins:[null,0,{}, {name:"named",config:{
    apiKey:"synthetic-key", clientSecrets:["one","two"], redirectURL:"https://example.test/redirect",
    db:{password:42, token:"synthetic", dates:[{name:"one"}], empty:[]},
  }}],
}};`;

const cases = [];
function add(name, args, { files = {}, capture = [], sql, expectCode = 0, text, agent } = {}) {
  cases.push({ name, args, files, capture, sql, expectCode, text, agent });
}
const generate = (file, ...flags) => [
  "generate",
  "--config",
  "auth.mjs",
  "--output",
  file,
  ...flags,
];
const migrate = (...flags) => ["migrate", "--config", "auth.mjs", ...flags];
const info = (...flags) => ["info", "--config", "auth.mjs", ...flags];

for (const [name, index, extra, version, expectCode, text] of [
  [
    "unmapped-index",
    "@@unique([connection_id, external_id])\n @@index([connection_id, provisioning_status])",
    "",
    "6.19.0",
    0,
    /overwritten successfully/,
  ],
  [
    "mapped-index",
    '@@unique([connection_id, external_id], map: "directory_user_connection_id_external_id_uidx")',
    "",
    "7.0.0",
    0,
    /overwritten successfully/,
  ],
  [
    "wrong-index",
    '@@index([external_id], map: "Directory_User_Connection_Id_External_Id_UIDX")',
    "",
    "7.0.0",
    1,
    /does not match the configured fields/,
  ],
  ["unexpected-required", "", "unrelated String", "7.0.0", 0, /rejects every insert/],
  [
    "unsupported-length-index",
    "@@unique([connection_id(length: 20), external_id])",
    "",
    "7.0.0",
    0,
    /overwritten successfully/,
  ],
])
  add("prisma/" + name, generate("schema.prisma", "--yes"), {
    files: {
      "auth.mjs": fakeAdapter("prisma", "mysql", compound),
      "package.json": JSON.stringify({
        name: "local-fixture",
        version: "0.0.0",
        devDependencies: { prisma: version },
      }),
      "schema.prisma": prisma(directoryModel(index, extra)),
    },
    capture: ["schema.prisma"],
    expectCode,
    text,
  });
add("prisma/mongodb", generate("schema.prisma", "--yes"), {
  files: { "auth.mjs": fakeAdapter("prisma", "mongodb") },
  capture: ["schema.prisma"],
  text: /generated successfully/,
});
add("prisma/prisma7-new", generate("schema.prisma", "--yes"), {
  files: {
    "auth.mjs": fakeAdapter("prisma", "postgresql"),
    "package.json": JSON.stringify({ dependencies: { prisma: "^7.0.0" } }),
  },
  capture: ["schema.prisma"],
  text: /generated successfully/,
});
for (const shape of ["json-lists", "relation-actions"]) {
  const additional =
    shape === "json-lists"
      ? `user:{additionalFields:{
    empty:{type:"string[]",defaultValue:[]}, list:{type:"number[]",defaultValue:[1,2]},
    jsonEmpty:{type:"json",defaultValue:{}}, jsonList:{type:"json",defaultValue:[1,false]},
    jsonObjects:{type:"json",defaultValue:[{a:1}]}, looseBool:{type:"boolean",required:false},
    big:{type:"number",bigint:true}, date:{type:"date",required:false}, string:{type:"string",defaultValue:"visible"},
  }},`
      : `user:{additionalFields:{
    creator:{type:"string",required:false,references:{model:"user",field:"id",onDelete:"no action"}},
    editor:{type:"string",required:false,references:{model:"user",field:"id",onDelete:"set default"}},
    reviewer:{type:"string",required:false,references:{model:"user",field:"id",onDelete:"restrict"}},
    spouse:{type:"string",required:false,unique:true,references:{model:"user",field:"id"}},
  }},`;
  for (const [generator, provider] of shape === "json-lists"
    ? [
        ["prisma", "postgresql"],
        ["drizzle", "pg"],
      ]
    : [
        ["prisma", "postgresql"],
        ["drizzle", "pg"],
        ["drizzle", "mysql"],
      ]) {
    const file = generator === "prisma" ? "schema.prisma" : "schema.ts";
    add(`${generator}/${provider}-${shape}`, generate(file, "--yes"), {
      files: { "auth.mjs": fakeAdapter(generator, provider, additional) },
      capture: [file],
      text: /generated successfully/,
    });
  }
}
add("generate/custom-adapter", generate("custom.txt", "--yes"), {
  files: {
    "auth.mjs": `export default { options: { telemetry:{enabled:false},
    database: () => ({ id:"custom", transaction: async fn=>fn(),
      createSchema: async (_,path) => ({ code:"custom schema\\n", path, overwrite:false }),
    }),
  } };`,
  },
  capture: ["custom.txt"],
  text: /generated successfully/,
});
add("generate/unknown-adapter", generate("schema.ts", "--yes"), {
  files: { "auth.mjs": fakeAdapter("custom", "sqlite") },
  expectCode: 1,
  text: /is not supported/,
});
add("generate/missing-drizzle-provider", generate("schema.ts", "--yes"), {
  files: { "auth.mjs": fakeAdapter("drizzle", null) },
  expectCode: 1,
  text: /provider type is undefined/,
});
add("generate/no-input", generate("schema.ts", "--yes"), {
  expectCode: 1,
  text: /Couldn't find the config file/,
});
add("generate/no-overwrite", generate("schema.ts"), {
  files: { "auth.mjs": fakeAdapter("drizzle", "sqlite"), "schema.ts": "// pre-existing schema\n" },
  capture: ["schema.ts"],
  expectCode: 2,
  text: /without --yes in non-interactive mode/,
});
add("generate/output-directory", generate("models", "--yes"), {
  files: { "auth.mjs": fakeAdapter("drizzle", "sqlite"), "models/.keep": "" },
  capture: ["models/auth-schema.ts"],
  text: /generated successfully/,
});
for (const kind of ["drizzle", "prisma", "custom"])
  add("migrate/adapter-" + kind, migrate("--yes"), {
    files: { "auth.mjs": fakeAdapter(kind, "sqlite") },
    expectCode: kind === "custom" ? 1 : 0,
    text: /only works with the built-in|isn't supported/,
  });
add("migrate/no-confirmation", migrate(), {
  files: { "auth.mjs": sqliteOptions },
  sql: "",
  expectCode: 2,
  text: /without --yes in non-interactive mode/,
});
add("migrate/deprecated-yes", migrate("--y"), {
  files: { "auth.mjs": sqliteOptions },
  sql: "",
  text: /WARNING: --y is deprecated/,
});
const required = sqliteOptions.replace(
  "database: new",
  'account:{additionalFields:{plan:{type:"string",required:true}}}, database: new',
);
add("migrate/refuse-populated-column", migrate("--yes"), {
  files: { "auth.mjs": required },
  sql: populated,
  expectCode: 1,
  text: /Cannot add required column "plan"/,
});
add("generate/explain-populated-column", generate("migration.sql", "--yes"), {
  files: { "auth.mjs": required },
  sql: populated,
  capture: ["migration.sql"],
  text: /corrupts a populated database/,
});
add("migrate/unexpected-required", migrate("--yes"), {
  files: { "auth.mjs": sqliteOptions },
  sql:
    populated +
    ';ALTER TABLE "user" ADD COLUMN "provisioning_region" TEXT NOT NULL DEFAULT \'local\';CREATE TABLE "session" (id text primary key, "legacyRequired" text NOT NULL)',
  expectCode: 1,
  text: /cannot write to/,
});
const dependencies = JSON.stringify({
  name: "local-fixture",
  version: "0.0.0",
  dependencies: { react: "^19.0", pg: "^8.0", drizzle: "unused" },
  optionalDependencies: { "better-auth": "~1.7.0" },
});
for (const [manager, agent] of [
  ["yarn", "yarn/4"],
  ["pnpm", "pnpm/10"],
  ["bun", "bun/1"],
]) {
  add("info/" + manager, info("--json"), {
    files: { "auth.mjs": infoConfig, "package.json": dependencies },
    agent,
    text: /\[REDACTED\]/,
  });
}
add("info/text", info(), {
  files: { "auth.mjs": infoConfig, "package.json": dependencies },
  text: /Configuration:/,
});
add("info/no-config", info("--json"), { text: /error/ });
add("init/empty", ["init", "--package-manager", "pnpm"], {
  expectCode: 1,
  text: /No package.json found/,
});
add("init/noninteractive", ["init", "--package-manager", "npm"], {
  files: { "package.json": dependencies },
  expectCode: 2,
  text: /non-interactive mode/,
});

async function observe(root, row, run) {
  const cwd = join(root, "offline-cli", row.name);
  await mkdir(cwd, { recursive: true });
  for (const [file, contents] of Object.entries(row.files)) {
    const path = join(cwd, file);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, contents);
  }
  const database = join(cwd, "project.sqlite");
  if (row.sql !== undefined) {
    const db = new DatabaseSync(database);
    try {
      if (row.sql) db.exec(row.sql);
    } finally {
      db.close();
    }
  }

  const command = await run(cwd, row.args, {
    ...environment,
    ...(row.agent && { npm_config_user_agent: row.agent }),
  });
  const result = commandResult(command, root, row.name);
  if (result.code !== row.expectCode || !row.text.test(result.stdout + result.stderr)) {
    throw new Error(
      `${row.name}: unexpected exit ${result.code}\n${result.stdout}${result.stderr}`,
    );
  }
  const files = Object.fromEntries(
    await Promise.all(
      row.capture.map(async (file) => [
        file,
        normalizeGeneratedSchema(normalizeOutput(await readFile(join(cwd, file), "utf8"), root)),
      ]),
    ),
  );
  if (row.sql === undefined) return { name: row.name, ...result, files };

  const db = new DatabaseSync(database, { readOnly: true });
  try {
    const schema = db
      .prepare("select type, name, sql from sqlite_schema order by type, name")
      .all();
    const rows = Object.fromEntries(
      ["user", "account"]
        .filter((name) => schema.some((entry) => entry.type === "table" && entry.name === name))
        // Compare physical column names and values, including SQLite date-only text.
        .map((name) => [
          name,
          db.prepare(`select * from "${name}" order by id`).all().map(Object.entries),
        ]),
    );
    return { name: row.name, ...result, files, database: { schema, rows } };
  } finally {
    db.close();
  }
}
