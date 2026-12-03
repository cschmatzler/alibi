import { apiKey } from "@better-auth/api-key";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { getMigrations } from "better-auth/db/migration";

import { createDatabase } from "../sqlite.ts";

const profilePath = "/__test/profiles/api-key-custom-schema/api/auth";
const statePath = "/__test/api-key-custom-schema/state";

export async function apiKeySchemaFixture(base: BetterAuthOptions) {
  const database = createDatabase(":memory:");
  const options: BetterAuthOptions = {
    ...base,
    database,
    basePath: profilePath,
    plugins: [
      apiKey(
        { enableMetadata: true, enableSessionForAPIKeys: true, rateLimit: { enabled: false } },
        {
          schema: {
            apikey: {
              modelName: "fixture_api_credentials",
              fields: {
                name: "fixture_label",
                metadata: "fixture_metadata",
                referenceId: "fixture_owner",
                key: "fixture_digest",
                lastRequest: "fixture_last_request",
              },
            },
          },
        },
      ),
    ],
  };
  await (await getMigrations(options)).runMigrations();
  const auth = betterAuth(options);
  return async (request: Request): Promise<Response | null> => {
    const url = new URL(request.url);
    if (url.pathname.startsWith(`${profilePath}/`)) {
      return auth.handler(request);
    }
    if (url.pathname !== statePath) {
      return null;
    }
    const tables = database
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('apikey', 'fixture_api_credentials') ORDER BY name",
      )
      .all() as { name: string }[];
    const tableNames = tables.map(({ name }) => name);
    const columns = database
      .prepare("SELECT name FROM pragma_table_info('fixture_api_credentials')")
      .all() as { name: string }[];
    const columnNames = new Set(columns.map(({ name }) => name));
    if (
      ![
        "fixture_label",
        "fixture_metadata",
        "fixture_owner",
        "fixture_digest",
        "fixture_last_request",
      ].every((name) => columnNames.has(name))
    ) {
      return Response.json({ tables: tableNames, rows: [] });
    }
    const rows = database
      .prepare(
        "SELECT id, fixture_label AS name, fixture_metadata AS metadata, fixture_last_request IS NOT NULL AS used FROM fixture_api_credentials WHERE fixture_owner = ? ORDER BY fixture_label",
      )
      .all(url.searchParams.get("userId")) as {
      id: string;
      name: string;
      metadata: string | null;
      used: number;
    }[];
    return Response.json({
      tables: tableNames,
      rows: rows.map((row) => ({
        ...row,
        metadata: row.metadata === null ? null : JSON.parse(row.metadata),
        used: Boolean(row.used),
      })),
    });
  };
}
