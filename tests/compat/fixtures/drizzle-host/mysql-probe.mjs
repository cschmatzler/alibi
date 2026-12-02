import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { generateMySQLDrizzleJson, generateMySQLMigration } from "drizzle-kit/api";
import { drizzle } from "drizzle-orm/mysql2";
import { createConnection } from "mysql2/promise";

import { authOptions } from "../../reference-server/probes/auth-interop.mjs";
import { runMysqlAuthProbe } from "../../reference-server/probes/mysql-auth-interop.mjs";

const require = createRequire(new URL("../../reference-server/package.json", import.meta.url));
const { generateDrizzleSchema } = await import(pathToFileURL(require.resolve("auth/api")));
const { betterAuth } = await import(pathToFileURL(require.resolve("better-auth")));
const { drizzleAdapter } = await import(
  pathToFileURL(require.resolve("better-auth/adapters/drizzle"))
);

await runMysqlAuthProbe("created_at", async ({ seed, connectionString }) => {
  const { code } = await generateDrizzleSchema({
    options: authOptions,
    adapter: { options: { provider: "mysql" } },
    file: "auth-schema.ts",
  });
  if (!code) throw new Error("Better Auth did not generate the MySQL Drizzle schema");
  const source = code.replace(
    /from ["'](drizzle-orm(?:\/mysql-core)?)["']/g,
    (_, dependency) => `from ${JSON.stringify(import.meta.resolve(dependency))}`,
  );
  const models = await import(`data:text/javascript,${encodeURIComponent(source)}`);
  const sql = await createConnection(connectionString);
  try {
    if (seed) {
      const before = await generateMySQLDrizzleJson({});
      const after = await generateMySQLDrizzleJson(models, before.id);
      for (const statement of await generateMySQLMigration(before, after))
        await sql.query(statement);
    }
    const db = drizzle(sql, { schema: models, mode: "default" });
    return {
      auth: betterAuth({ ...authOptions, database: drizzleAdapter(db, { provider: "mysql" }) }),
      query: async (statement) => (await sql.query(statement))[0],
      dispose: () => sql.end(),
    };
  } catch (error) {
    await sql.end();
    throw error;
  }
});
