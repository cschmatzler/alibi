import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { getAuthTables } from "@better-auth/core/db";
import { generateDrizzleSchema } from "auth/api";
import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import Database from "better-sqlite3";
import { drizzle } from "drizzle-orm/better-sqlite3";
import { getTableConfig, integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

const [file, operation, dates] = process.argv.slice(2);
const secret = "drizzle-sqlite-fixture-secret-at-least-32-characters";
const password = "drizzle-fixture-password";
const baseURL = "http://localhost:3000";

function column(name, definition) {
  let builder;
  switch (definition.type) {
    case "boolean":
      builder = integer(name, { mode: "boolean" });
      break;
    case "number":
      builder = integer(name);
      break;
    case "date":
    case "string":
      builder = text(name);
      break;
    default:
      throw new Error(`Unexpected fixture field type: ${definition.type}`);
  }
  return definition.required === false ? builder : builder.notNull();
}

function schemaFor(options) {
  return Object.fromEntries(
    Object.entries(getAuthTables(options)).map(([model, table]) => [
      model,
      sqliteTable(table.modelName, {
        id: text("id").primaryKey(),
        ...Object.fromEntries(
          Object.entries(table.fields).map(([field, definition]) => [
            field,
            column(definition.fieldName ?? field, definition),
          ]),
        ),
      }),
    ]),
  );
}

async function generatedSchema(options) {
  const { code } = await generateDrizzleSchema({
    options,
    adapter: { options: { provider: "sqlite" } },
    file: join(dirname(file), "auth-schema.ts"),
  });
  if (!code) throw new Error("Better Auth did not generate a Drizzle schema");
  const source = code.replace(
    /from ["'](drizzle-orm(?:\/sqlite-core)?)["']/g,
    (_, dependency) => `from ${JSON.stringify(import.meta.resolve(dependency))}`,
  );
  return import(`data:text/javascript,${encodeURIComponent(source)}`);
}

const quote = (identifier) => `"${identifier.replaceAll('"', '""')}"`;

function installGeneratedTables(db, schema, options) {
  for (const [model, table] of Object.entries(getAuthTables(options))) {
    const config = getTableConfig(schema[model]);
    const columns = config.columns.map((column) =>
      [
        quote(column.name),
        column.getSQLType(),
        column.primary && "PRIMARY KEY",
        column.notNull && "NOT NULL",
        column.isUnique && "UNIQUE",
      ]
        .filter(Boolean)
        .join(" "),
    );
    if (config.name !== table.modelName) throw new Error(`Unexpected table ${config.name}`);
    db.exec(`CREATE TABLE ${quote(config.name)} (${columns.join(", ")})`);
  }
}

const sqlite = new Database(file, { fileMustExist: true });
try {
  const options = {
    baseURL,
    secret,
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
  };
  const schema = dates === "integer" ? await generatedSchema(options) : schemaFor(options);
  if (dates === "integer" && operation === "seed") installGeneratedTables(sqlite, schema, options);
  const auth = betterAuth({
    ...options,
    database: drizzleAdapter(drizzle(sqlite, { schema }), { provider: "sqlite", schema }),
  });
  const { adapter } = await auth.$context;

  async function call(path, body, cookie) {
    const response = await auth.handler(
      new Request(new URL(`/api/auth/${path}`, baseURL), {
        method: body === undefined ? "GET" : "POST",
        headers: {
          origin: baseURL,
          "content-type": "application/json",
          ...(cookie ? { cookie } : {}),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      }),
    );
    const data = await response.json();
    if (response.status !== 200 || !data) {
      throw new Error(`${path}: expected a successful response, received ${response.status}`);
    }
    return {
      data,
      cookie: response.headers
        .getSetCookie()
        .map((entry) => entry.split(";")[0])
        .join("; "),
    };
  }

  if (operation === "seed") {
    const { data, cookie } = await call("sign-up/email", {
      name: "Drizzle owner",
      email: "drizzle-owner@example.test",
      password,
    });
    const expiresAt = new Date("2099-01-02T03:04:05.678Z");
    const verification = await adapter.create({
      model: "verification",
      data: { identifier: "drizzle-proof", value: "drizzle-value", expiresAt },
    });
    console.log(
      JSON.stringify({
        id: data.user.id,
        createdAt: data.user.createdAt,
        cookie,
        verificationExpiresAt: verification.expiresAt,
      }),
    );
  } else if (operation === "verify") {
    const input = JSON.parse(readFileSync(0, "utf8"));
    const { data: session } = await call("get-session", undefined, input.cookie);
    const { data: signIn } = await call("sign-in/email", {
      email: "rust-owner@example.test",
      password,
    });
    const account = await adapter.findOne({
      model: "account",
      where: [{ field: "id", value: input.accountId }],
    });
    const verification = await adapter.findOne({
      model: "verification",
      where: [{ field: "identifier", value: "rust-proof" }],
    });
    console.log(
      JSON.stringify({
        drizzleOwner: { id: session.user.id, name: session.user.name },
        rustOwner: { id: signIn.user.id, name: signIn.user.name },
        sessions: sqlite.prepare('SELECT count(*) AS total FROM "session"').get().total,
        dateKinds: sqlite
          .prepare(
            `SELECT DISTINCT typeof(${quote(schema.user.createdAt.name)}) AS kind FROM "user"`,
          )
          .all(),
        verificationExpiresAt: verification.expiresAt,
        accessTokenExpiresAt: account.accessTokenExpiresAt,
      }),
    );
  } else {
    throw new Error(`Unknown fixture operation: ${operation}`);
  }
} finally {
  sqlite.close();
}
