import { memoryAdapter } from "@better-auth/memory-adapter";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { jwt } from "better-auth/plugins";

import { createDatabase } from "../sqlite.ts";

export async function observation(invoke: () => Promise<Response>) {
  try {
    return { status: (await invoke()).status };
  } catch (error) {
    if (
      error instanceof Error &&
      "code" in error &&
      error.code === "SCHEMA_MISMATCH" &&
      "findings" in error
    ) {
      return { code: error.code, findings: error.findings, message: error.message };
    }
    throw error;
  }
}

async function unavailableSchemaCheck(setup: BetterAuthOptions) {
  const results = [];
  for (const [validateSchema, disabled] of [
    [undefined, false],
    [true, false],
    [false, false],
    [true, true],
  ] as const) {
    const logs: { level: string; message: string }[] = [];
    const auth = betterAuth({
      baseURL: setup.baseURL,
      secret: setup.secret,
      database: memoryAdapter({}),
      advanced: { database: { validateSchema } },
      logger: { level: "debug", disabled, log: (level, message) => logs.push({ level, message }) },
    });
    const context = await auth.$context;
    const response = await auth.handler(new Request(`${setup.baseURL}/api/auth/ok`));
    results.push({ logs, explicitCheck: !!context.explicitSchemaCheck, status: response.status });
  }
  return results;
}

async function jwtSchemaCheck(options: BetterAuthOptions) {
  const database = createDatabase();
  try {
    const setup = { baseURL: options.baseURL as string, secret: options.secret, database };
    const configured = { ...setup, plugins: [jwt()] };
    await (await getMigrations(configured)).runMigrations();
    const request = () => new Request(`${setup.baseURL}/api/auth/ok`);
    database.exec('ALTER TABLE "jwks" DROP COLUMN "alg"');
    const jwtAuth = betterAuth(configured);
    const missingColumn = await observation(() => jwtAuth.handler(request()));
    const plainAuth = betterAuth(setup);
    const withoutPlugin = await observation(() => plainAuth.handler(request()));
    database.exec('DROP TABLE "jwks"');
    const newAuth = betterAuth(configured);
    const missingTable = await observation(() => newAuth.handler(request()));
    database.exec('CREATE TABLE "jwks" (id TEXT PRIMARY KEY)');
    const partialAuth = betterAuth(configured);
    const partial = await observation(() => partialAuth.handler(request()));
    return { withoutPlugin, missingColumn, missingTable, partial };
  } finally {
    database.close();
  }
}

export async function schemaValidationFixture(options: BetterAuthOptions) {
  const database = createDatabase();
  const unrelatedDatabase = createDatabase();
  try {
    const setup = { baseURL: options.baseURL as string, secret: options.secret, database };
    const auth = betterAuth(setup);
    const ok = () => new Request(`${setup.baseURL}/api/auth/ok`);
    const beforeHttp = await observation(() => auth.handler(ok()));
    const beforeServer = await observation(() =>
      auth.api.getSession({ headers: new Headers(), asResponse: true }),
    );
    const sibling = betterAuth(setup);
    const beforeSibling = await observation(() => sibling.handler(ok()));
    const unrelated = betterAuth({ ...setup, database: unrelatedDatabase });
    const unrelatedBefore = await observation(() => unrelated.handler(ok()));
    unrelatedDatabase.exec('CREATE TABLE "user" (id TEXT PRIMARY KEY)');
    await (await getMigrations(setup)).runMigrations();
    const migrated = await observation(() => auth.handler(ok()));
    const migratedSibling = await observation(() => sibling.handler(ok()));
    const unrelatedAfter = await observation(() => unrelated.handler(ok()));
    database.exec('ALTER TABLE "user" DROP COLUMN "image"');
    database.exec('ALTER TABLE "user" ADD COLUMN "legacy" TEXT NOT NULL');
    database.exec('ALTER TABLE "user" ADD COLUMN "note" TEXT');
    database.exec(`ALTER TABLE "user" ADD COLUMN "preset" TEXT NOT NULL DEFAULT 'retained'`);
    const cached = await observation(() => auth.handler(ok()));
    const fresh = betterAuth(setup);
    const drift = await observation(() => fresh.handler(ok()));
    const disabled = betterAuth({ ...setup, advanced: { database: { validateSchema: false } } });
    const bypass = await observation(() => disabled.handler(ok()));
    const check = (await disabled.$context).explicitSchemaCheck;
    const explicit = await observation(async () => {
      if (!check) throw new Error("Missing explicit schema check");
      await check();
      return new Response(null);
    });
    return Response.json({
      beforeHttp,
      beforeServer,
      beforeSibling,
      unrelatedBefore,
      migrated,
      migratedSibling,
      unrelatedAfter,
      cached,
      drift,
      bypass,
      explicit,
      unavailable: await unavailableSchemaCheck(setup),
      jwt: await jwtSchemaCheck(options),
    });
  } finally {
    database.close();
    unrelatedDatabase.close();
  }
}
