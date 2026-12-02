import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { generateDrizzleJson, generateMigration } from "drizzle-kit/api";
import { drizzle } from "drizzle-orm/node-postgres";
import { pgSchema } from "drizzle-orm/pg-core";

import { authOptions } from "../../reference-server/probes/auth-interop.mjs";
import { runPostgresAuthProbe } from "../../reference-server/probes/postgres-auth-interop.mjs";

const require = createRequire(new URL("../../reference-server/package.json", import.meta.url));
const { generateDrizzleSchema } = await import(pathToFileURL(require.resolve("auth/api")));
const { betterAuth } = await import(pathToFileURL(require.resolve("better-auth")));
const { drizzleAdapter } = await import(
  pathToFileURL(require.resolve("better-auth/adapters/drizzle"))
);

await runPostgresAuthProbe("created_at", async ({ schema, seed, sql }) => {
  const { code } = await generateDrizzleSchema({
    options: authOptions,
    adapter: { options: { provider: "pg", schemaName: schema } },
    file: `${schema}/auth-schema.ts`,
  });
  if (!code) throw new Error("Better Auth did not generate the PostgreSQL Drizzle schema");
  const source = code.replace(
    /from ["'](drizzle-orm(?:\/pg-core)?)["']/g,
    (_, dependency) => `from ${JSON.stringify(import.meta.resolve(dependency))}`,
  );
  const models = await import(`data:text/javascript,${encodeURIComponent(source)}`);
  if (seed) {
    const before = generateDrizzleJson({ namespace: pgSchema(schema) });
    const after = generateDrizzleJson(models, before.id);
    const statements = await generateMigration(before, after);
    for (const statement of statements) await sql.query(statement);
  }
  const db = drizzle(sql, { schema: models });
  return { auth: betterAuth({ ...authOptions, database: drizzleAdapter(db, { provider: "pg" }) }) };
});
