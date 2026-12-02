import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { PrismaBetterSqlite3 } from "@prisma/adapter-better-sqlite3";
import Database from "better-sqlite3";

import {
  authOptions,
  inspectDatabase,
  runSqliteAuthProbe,
} from "../../reference-server/probes/sqlite-auth-interop.mjs";
import { PrismaClient } from "./.tmp/client/client.ts";

const [file, operation, dates] = process.argv.slice(2);
const require = createRequire(new URL("../../reference-server/package.json", import.meta.url));
const { betterAuth } = await import(pathToFileURL(require.resolve("better-auth")));
const { prismaAdapter } = await import(
  pathToFileURL(require.resolve("better-auth/adapters/prisma"))
);
const sqlite = new Database(file, { fileMustExist: true });
const prisma = new PrismaClient({
  adapter: new PrismaBetterSqlite3(
    { url: "file:" + file },
    { timestampFormat: dates === "integer" ? "unixepoch-ms" : "iso8601" },
  ),
});

try {
  if (operation === "seed") {
    sqlite.exec(readFileSync(new URL("./.tmp/schema.sql", import.meta.url), "utf8"));
  }
  const auth = betterAuth({
    ...authOptions,
    database: prismaAdapter(prisma, { provider: "sqlite" }),
  });
  const result = await runSqliteAuthProbe(auth, operation, () =>
    inspectDatabase(sqlite, "createdAt"),
  );
  console.log(JSON.stringify(result));
} finally {
  await prisma.$disconnect();
  sqlite.close();
}
