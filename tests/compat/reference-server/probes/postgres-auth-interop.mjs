import { Client } from "pg";

import { runAuthProbe } from "./auth-interop.mjs";

export async function runPostgresAuthProbe(createdColumn, setup) {
  const [schema, operation] = process.argv.slice(2);
  if (!/^interop_[0-9a-f]{32}$/.test(schema)) throw new Error("Invalid disposable schema name");
  const connectionString = process.env.ALIBI_INTEROP_TEST_POSTGRES_URL;
  if (!connectionString) throw new Error("Missing disposable PostgreSQL connection");
  const sql = new Client({ connectionString });
  let dispose;
  try {
    await sql.connect();
    const seed = operation === "seed";
    if (seed) await sql.query(`CREATE SCHEMA "${schema}"`);
    await sql.query(`SET search_path = "${schema}"`);
    const runtime = await setup({ schema, seed, sql, connectionString });
    dispose = runtime.dispose;
    const column = '"' + createdColumn.replaceAll('"', '""') + '"';
    const result = await runAuthProbe(runtime.auth, operation, async () => ({
      sessions: (await sql.query('SELECT count(*)::int AS total FROM "session"')).rows[0].total,
      dateKinds: (await sql.query(`SELECT DISTINCT pg_typeof(${column})::text AS kind FROM "user"`))
        .rows,
    }));
    console.log(JSON.stringify(result));
  } finally {
    try {
      await dispose?.();
    } finally {
      await sql.end();
    }
  }
}
