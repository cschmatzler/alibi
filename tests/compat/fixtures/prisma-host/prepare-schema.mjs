import { mkdir, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { authOptions } from "../../reference-server/probes/auth-interop.mjs";

const require = createRequire(new URL("../../reference-server/package.json", import.meta.url));
const { generatePrismaSchema } = await import(pathToFileURL(require.resolve("auth/api")));
const provider = process.env.PRISMA_PROBE_PROVIDER ?? "sqlite";
if (!["sqlite", "postgresql", "mysql"].includes(provider))
  throw new Error("Unsupported Prisma probe provider");
const directory = `.tmp/${provider}`;
const { code } = await generatePrismaSchema({
  options: authOptions,
  adapter: { options: { provider } },
  file: `${directory}/better-auth-default.prisma`,
});
const client = 'provider = "prisma-client"';
if (!code?.includes(client)) throw new Error("The generated Prisma schema lacks a Prisma 7 client");
await mkdir(directory, { recursive: true });
await writeFile(
  `${directory}/schema.prisma`,
  code.replace(client, client + '\n  output = "./client"'),
);
