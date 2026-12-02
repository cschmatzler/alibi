import { dirname, join } from "node:path";

import { getAuthTables } from "@better-auth/core/db";
import { generateDrizzleSchema } from "auth/api";
import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import Database from "better-sqlite3";
import { drizzle } from "drizzle-orm/better-sqlite3";
import { getTableConfig, integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

import { authOptions, inspectDatabase, runSqliteAuthProbe } from "./sqlite-auth-interop.mjs";

const [file, operation, dates] = process.argv.slice(2);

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
  const options = authOptions;
  const schema = dates === "integer" ? await generatedSchema(options) : schemaFor(options);
  if (dates === "integer" && operation === "seed") installGeneratedTables(sqlite, schema, options);
  const auth = betterAuth({
    ...options,
    database: drizzleAdapter(drizzle(sqlite, { schema }), { provider: "sqlite", schema }),
  });
  const result = await runSqliteAuthProbe(auth, operation, () =>
    inspectDatabase(sqlite, schema.user.createdAt.name),
  );
  console.log(JSON.stringify(result));
} finally {
  sqlite.close();
}
