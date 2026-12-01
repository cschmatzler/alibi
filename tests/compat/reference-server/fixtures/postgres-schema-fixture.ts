import { betterAuth, type BetterAuthOptions } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { PostgresDialect } from "kysely";
import { Pool } from "pg";

import { observation } from "./schema-validation-fixture.ts";

export async function postgresSchemaFixture(base: BetterAuthOptions) {
  const connectionURL = process.env.BETTER_AUTH_TEST_POSTGRES_URL;
  if (!connectionURL) {
    return {
      async handle(_request: Request) {
        return null;
      },
      async reset() {},
    };
  }
  const pool = new Pool({ connectionString: connectionURL, max: 1 });
  const namespace = `compat_schema_ts_${Number(process.env.PORT)}`;
  const options: BetterAuthOptions = {
    ...base,
    database: {
      dialect: new PostgresDialect({ pool }),
      type: "postgres",
      schemaName: namespace,
    },
    basePath: "/__test/profiles/postgres-schema/api/auth",
    plugins: [],
  };
  await (await getMigrations(options)).runMigrations();
  const auth = betterAuth(options);
  return {
    async reset() {
      await pool.query(
        `DELETE FROM "${namespace}"."session";
         DELETE FROM "${namespace}"."account";
         DELETE FROM "${namespace}"."verification";
         DELETE FROM "${namespace}"."user"`,
      );
    },
    async handle(request: Request) {
      const url = new URL(request.url);
      if (url.pathname.startsWith("/__test/profiles/postgres-schema/api/auth/")) {
        return auth.handler(request);
      }
      if (
        url.pathname === "/api/auth/__test/postgres-schema-validation" &&
        request.method === "GET"
      ) {
        return observeSchemaValidation(pool, base, `${namespace}_validation`);
      }
      if (url.pathname === "/__test/postgres-schema/state") {
        const schemas = (
          await pool.query(
            "SELECT schema_name FROM information_schema.schemata WHERE schema_name = $1",
            [namespace],
          )
        ).rows;
        const users = (
          await pool.query(`SELECT id, name, email FROM "${namespace}"."user" ORDER BY email`)
        ).rows;
        const sessions = (
          await pool.query(`SELECT "userId" AS owner FROM "${namespace}"."session"`)
        ).rows;
        const path = (await pool.query("SHOW search_path")).rows;
        return Response.json({
          schemaExists: schemas.length === 1,
          connectionUsesNamespace: path[0].search_path.includes(namespace),
          users,
          sessions,
        });
      }
      return null;
    },
  };
}

async function observeSchemaValidation(pool: Pool, base: BetterAuthOptions, namespace: string) {
  const options = {
    baseURL: base.baseURL as string,
    secret: base.secret,
    database: { dialect: new PostgresDialect({ pool }), type: "postgres", schemaName: namespace },
  } satisfies BetterAuthOptions;
  const auth = betterAuth(options);
  const request = () => new Request(`${options.baseURL}/api/auth/ok`);
  try {
    const before = await observation(() => auth.handler(request()));
    await (await getMigrations(options)).runMigrations();
    const migrated = await observation(() => auth.handler(request()));
    const searchPath = (await pool.query("SHOW search_path")).rows[0].search_path as string;
    let withTemporaryShadow;
    try {
      await pool.query(`SET search_path TO "${namespace}"`);
      await pool.query('CREATE TEMP TABLE "user" (id text PRIMARY KEY)');
      const unqualified = betterAuth({
        ...options,
        database: { dialect: new PostgresDialect({ pool }), type: "postgres" },
      });
      withTemporaryShadow = await observation(() => unqualified.handler(request()));
    } finally {
      await pool.query('DROP TABLE IF EXISTS pg_temp."user"');
      await pool.query("SELECT set_config('search_path', $1, false)", [searchPath]);
    }
    await pool.query(`
      ALTER TABLE "${namespace}"."user" DROP COLUMN image,
        ADD COLUMN issuer text NOT NULL,
        ADD COLUMN defaulted text NOT NULL DEFAULT '',
        ADD COLUMN spare text,
        ADD COLUMN generated bigint GENERATED ALWAYS AS IDENTITY
    `);
    const cached = await observation(() => auth.handler(request()));
    const fresh = betterAuth({ ...options, advanced: { database: { validateSchema: false } } });
    const check = (await fresh.$context).explicitSchemaCheck;
    const drift = await observation(async () => {
      if (!check) throw new Error("Missing explicit PostgreSQL schema checker");
      await check();
      return new Response(null);
    });
    const bypass = await observation(() => fresh.handler(request()));
    return Response.json({ before, migrated, withTemporaryShadow, cached, drift, bypass });
  } finally {
    await pool.query(`DROP SCHEMA IF EXISTS "${namespace}" CASCADE`);
  }
}
