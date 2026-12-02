import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { PrismaMariaDb } from "@prisma/adapter-mariadb";

import { authOptions } from "../../reference-server/probes/auth-interop.mjs";
import { runMysqlAuthProbe } from "../../reference-server/probes/mysql-auth-interop.mjs";
import { PrismaClient } from "./.tmp/mysql/client/client.ts";

const require = createRequire(new URL("../../reference-server/package.json", import.meta.url));
const { betterAuth } = await import(pathToFileURL(require.resolve("better-auth")));
const { prismaAdapter } = await import(
  pathToFileURL(require.resolve("better-auth/adapters/prisma"))
);

await runMysqlAuthProbe("createdAt", async ({ seed, connectionString }) => {
  const prisma = new PrismaClient({ adapter: new PrismaMariaDb(connectionString) });
  try {
    if (seed) {
      const migration = readFileSync(new URL("./.tmp/mysql/schema.sql", import.meta.url), "utf8");
      for (const statement of migration.split(/;\s*(?:\r?\n|$)/)) {
        if (statement.trim()) await prisma.$executeRawUnsafe(statement);
      }
    }
    return {
      auth: betterAuth({ ...authOptions, database: prismaAdapter(prisma, { provider: "mysql" }) }),
      query: (statement) => prisma.$queryRawUnsafe(statement),
      dispose: () => prisma.$disconnect(),
    };
  } catch (error) {
    await prisma.$disconnect();
    throw error;
  }
});
