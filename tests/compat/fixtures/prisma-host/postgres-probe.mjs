import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { PrismaPg } from "@prisma/adapter-pg";
import { Client } from "pg";

import { authOptions, runAuthProbe } from "../../reference-server/probes/auth-interop.mjs";
import { PrismaClient } from "./.tmp/postgresql/client/client.ts";

const [schema, operation] = process.argv.slice(2);
if (!/^prisma_[0-9a-f]{32}$/.test(schema)) throw new Error("Invalid disposable schema name");
const connectionString = process.env.ALIBI_PRISMA_TEST_DATABASE_URL;
if (!connectionString) throw new Error("Missing disposable PostgreSQL connection");
const require = createRequire(new URL("../../reference-server/package.json", import.meta.url));
const { betterAuth } = await import(pathToFileURL(require.resolve("better-auth")));
const { prismaAdapter } = await import(
  pathToFileURL(require.resolve("better-auth/adapters/prisma"))
);
const sql = new Client({ connectionString });
const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString }, { schema }) });

try {
  await sql.connect();
  if (operation === "seed") {
    await sql.query(`CREATE SCHEMA "${schema}"`);
  }
  await sql.query(`SET search_path = "${schema}"`);
  if (operation === "seed") {
    await sql.query(readFileSync(new URL("./.tmp/postgresql/schema.sql", import.meta.url), "utf8"));
  }
  const auth = betterAuth({
    ...authOptions,
    database: prismaAdapter(prisma, { provider: "postgresql" }),
  });
  const result = await runAuthProbe(auth, operation, async () => ({
    sessions: (await sql.query('SELECT count(*)::int AS total FROM "session"')).rows[0].total,
    dateKinds: (await sql.query('SELECT DISTINCT pg_typeof("createdAt")::text AS kind FROM "user"'))
      .rows,
  }));
  console.log(JSON.stringify(result));
} finally {
  await prisma.$disconnect();
  await sql.end();
}
