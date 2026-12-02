import { readFileSync } from "node:fs";

import { getAuthTables } from "@better-auth/core/db";
import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import Database from "better-sqlite3";
import { drizzle } from "drizzle-orm/better-sqlite3";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

const [file, operation] = process.argv.slice(2);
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

const sqlite = new Database(file, { fileMustExist: true });
try {
  const options = {
    baseURL,
    secret,
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
  };
  const schema = schemaFor(options);
  const auth = betterAuth({
    ...options,
    database: drizzleAdapter(drizzle(sqlite, { schema }), { provider: "sqlite", schema }),
  });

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
    console.log(JSON.stringify({ id: data.user.id, cookie }));
  } else if (operation === "verify") {
    const input = JSON.parse(readFileSync(0, "utf8"));
    const { data: session } = await call("get-session", undefined, input.cookie);
    const { data: signIn } = await call("sign-in/email", {
      email: "rust-owner@example.test",
      password,
    });
    console.log(
      JSON.stringify({
        drizzleOwner: { id: session.user.id, name: session.user.name },
        rustOwner: { id: signIn.user.id, name: signIn.user.name },
        sessions: sqlite.prepare('SELECT count(*) AS total FROM "session"').get().total,
        dateKinds: sqlite.prepare('SELECT DISTINCT typeof("createdAt") AS kind FROM "user"').all(),
      }),
    );
  } else {
    throw new Error(`Unknown fixture operation: ${operation}`);
  }
} finally {
  sqlite.close();
}
