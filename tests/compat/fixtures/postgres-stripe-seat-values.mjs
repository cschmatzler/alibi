import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import pg from "../reference-server/node_modules/pg/lib/index.js";
import { Kysely, PostgresDialect } from "../reference-server/node_modules/kysely/dist/index.js";
import { kyselyAdapter } from "../reference-server/node_modules/@better-auth/kysely-adapter/dist/index.mjs";
import { stripe } from "../reference-server/node_modules/@better-auth/stripe/dist/index.mjs";
import { pin } from "./support/pinned-upstream.mjs";

for (const name of ["stripe", "kysely-adapter"]) {
  const url = new URL(`../reference-server/node_modules/@better-auth/${name}/package.json`, import.meta.url);
  assert.equal(JSON.parse(await readFile(url, "utf8")).version, pin.version);
}

const pool = new pg.Pool({ connectionString: process.env.STRIPE_FIXTURE_POSTGRES_URL, max: 1 });
const db = new Kysely({ dialect: new PostgresDialect({ pool }) });
const adapter = kyselyAdapter(db, { type: "postgres" })({
  plugins: [stripe({
    stripeClient: {},
    stripeWebhookSecret: "fixture",
    subscription: { enabled: true, plans: [] },
  })],
});
const model = "subscription";
const base = { plan: "standard", referenceId: "owner", status: "active", seats: 17 };
const inputs = [
  null, -2147483649, -2147483648, 2147483647, 2147483648, 1e21, 1e-8,
  ...Array.from({ length: 256 }, (_, i) => [-i, i, i + 0.25, -i - 0.75]).flat(),
];
const cases = [];
try {
  for (const [index, seats] of inputs.entries()) {
    const id = `reference-write-${index}`;
    const create = (id, fields) => adapter.create({ model, data: { id, ...base, ...fields }, forceAllowId: true });
    const where = [{ field: "id", value: id }];
    const observe = async (operation) => {
      try {
        const row = await operation();
        return { seats: row.seats, status: row.status };
      } catch (error) {
        if (error.code !== "22P02" && error.code !== "22003") throw error;
        return { error: true };
      }
    };
    const inserted = await observe(() => create(`reference-insert-${index}`, { seats }));
    await create(id, {});
    const updated = await observe(() => adapter.update({ model, update: { status: "trialing", seats }, where }));
    const saved = await observe(() => adapter.findOne({ model, where }));
    cases.push({ seats, inserted, updated, saved });
  }
} finally {
  await db.destroy();
}
console.log(JSON.stringify({ betterAuth: pin.version, cases }));
