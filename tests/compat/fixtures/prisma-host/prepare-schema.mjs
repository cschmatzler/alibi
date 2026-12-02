import { mkdir, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { authOptions } from "../../reference-server/probes/sqlite-auth-interop.mjs";

const require = createRequire(new URL("../../reference-server/package.json", import.meta.url));
const { generatePrismaSchema } = await import(pathToFileURL(require.resolve("auth/api")));
const { code } = await generatePrismaSchema({
  options: authOptions,
  adapter: { options: { provider: "sqlite" } },
  file: ".tmp/better-auth-default.prisma",
});
const client = 'provider = "prisma-client"';
if (!code?.includes(client)) throw new Error("The generated Prisma schema lacks a Prisma 7 client");
await mkdir(".tmp", { recursive: true });
await writeFile(".tmp/schema.prisma", code.replace(client, client + '\n  output = "./client"'));
