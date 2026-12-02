import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { PrismaPg } from "@prisma/adapter-pg";

import { authOptions } from "../../reference-server/probes/auth-interop.mjs";
import { runPostgresAuthProbe } from "../../reference-server/probes/postgres-auth-interop.mjs";
import { PrismaClient } from "./.tmp/postgresql/client/client.ts";

const require = createRequire(new URL("../../reference-server/package.json", import.meta.url));
const { betterAuth } = await import(pathToFileURL(require.resolve("better-auth")));
const { prismaAdapter } = await import(
  pathToFileURL(require.resolve("better-auth/adapters/prisma"))
);

await runPostgresAuthProbe("createdAt", async ({ schema, seed, sql, connectionString }) => {
  if (seed) {
    await sql.query(readFileSync(new URL("./.tmp/postgresql/schema.sql", import.meta.url), "utf8"));
  }
  const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString }, { schema }) });
  return {
    auth: betterAuth({
      ...authOptions,
      database: prismaAdapter(prisma, { provider: "postgresql" }),
    }),
    dispose: () => prisma.$disconnect(),
  };
});
