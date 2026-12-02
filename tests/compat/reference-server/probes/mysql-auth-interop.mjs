import { runAuthProbe } from "./auth-interop.mjs";

export async function runMysqlAuthProbe(createdColumn, setup) {
  const [operation] = process.argv.slice(2);
  const connectionString = process.env.ALIBI_INTEROP_TEST_MYSQL_URL;
  if (!connectionString) throw new Error("Missing disposable MySQL connection");
  const seed = operation === "seed";
  const { auth, query, dispose } = await setup({ seed, connectionString });
  try {
    const result = await runAuthProbe(auth, operation, async () => ({
      sessions: Number((await query("SELECT count(*) AS total FROM `session`"))[0].total),
      dateKinds: await query(`SELECT LOWER(COLUMN_TYPE) AS kind FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'user' AND COLUMN_NAME = '${createdColumn}'`),
    }));
    console.log(JSON.stringify(result));
  } finally {
    await dispose();
  }
}
