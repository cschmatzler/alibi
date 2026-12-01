import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario("database schema checks reject drift and refresh after migration", async (ctx) => {
  const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/schema-validation`);
  expect(response.status).toBe(200);
  const observed = (await response.json()) as unknown;
  const empty = {
    code: "SCHEMA_MISMATCH",
    findings: ["user", "session", "account", "verification"].map((table) => ({
      kind: "missing-table",
      table,
    })),
  };
  const drift = {
    code: "SCHEMA_MISMATCH",
    findings: [
      { kind: "missing-column", table: "user", column: "image" },
      { kind: "unexpected-required-column", table: "user", column: "legacy" },
    ],
  };
  const message =
    'Schema validation is not available for adapter "memory". Skipping schema validation. Database operations will proceed normally.';
  expect(observed).toMatchObject({
    beforeHttp: empty,
    beforeServer: empty,
    beforeSibling: empty,
    unrelatedBefore: empty,
    migrated: { status: 200 },
    migratedSibling: { status: 200 },
    unrelatedAfter: empty,
    cached: { status: 200 },
    drift,
    bypass: { status: 200 },
    explicit: drift,
    jwt: {
      withoutPlugin: { status: 200 },
      missingColumn: {
        code: "SCHEMA_MISMATCH",
        findings: [{ kind: "missing-column", table: "jwks", column: "alg" }],
      },
      missingTable: {
        code: "SCHEMA_MISMATCH",
        findings: [{ kind: "missing-table", table: "jwks" }],
      },
      partial: {
        code: "SCHEMA_MISMATCH",
        findings: ["publicKey", "privateKey", "createdAt", "expiresAt", "alg", "crv"].map(
          (column) => ({ kind: "missing-column", table: "jwks", column }),
        ),
      },
    },
    unavailable: ["debug", "warn", undefined, undefined].map((level) => ({
      logs: level ? [{ level, message }] : [],
      explicitCheck: false,
      status: 200,
    })),
  });
  return observed;
});
