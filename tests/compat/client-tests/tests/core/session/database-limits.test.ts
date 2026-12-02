import { expect } from "vitest";

import limits from "../../../../fixtures/database-limits.json" with { type: "json" };
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

const invalidSqliteBounds = new Set([
  "fraction",
  "negative-fraction",
  "small-negative-fraction",
  "nan",
  "infinity",
  "negative-infinity",
  "upper-bound",
  "lower-bound",
  "below-lower-bound",
]);

for (const engine of ["sqlite", "memory"] as const) {
  compatScenario(
    `database default limits retain ${engine} numeric paging semantics`,
    async (ctx) => {
      const observed = [];
      for (const [mode, raw] of Object.entries(limits)) {
        const limit = raw === null ? 100 : Number(raw);
        const page = (rows: number) => {
          if (engine === "memory") return Array.from({ length: rows }).slice(0, limit).length;
          if (invalidSqliteBounds.has(mode)) return "SQLITE_MISMATCH";
          return limit < 0 ? rows : Math.min(rows, limit === 0 ? 0 : limit);
        };
        const expected = {
          groups: [0, 1, 3].map((rows) => ({
            accounts: page(rows),
            accountsExplicit: Math.min(rows, 2),
            providers: page(rows),
            providerCount: rows,
            passkeys: page(rows),
            members: page(rows),
            apiKeys: page(rows),
            sessions: page(rows),
            sessionsActive: page(Math.max(0, rows - 1)),
            sessionsExplicit: Math.min(rows, 2),
            transaction: page(rows),
            transactionActive: page(Math.max(0, rows - 1)),
            transactionExplicit: Math.min(rows, 2),
          })),
          providers: page(4),
          jwks: page(3),
          jwksTransaction: page(3),
          jwksCommitted: true,
          users: page(103),
          usersOffset: page(101),
          usersExplicit: 2,
        };
        observed.push(
          await assertExactJsonModel(expected, async () => {
            const response = await ctx
              .actor()
              .fetch(
                `${ctx.baseURL}/api/auth/__test/database-limits?engine=${engine}&mode=${mode}`,
              );
            expect(response.status, mode).toBe(200);
            return response;
          }),
        );
      }
      return observed;
    },
    [],
    120_000,
  );
}
