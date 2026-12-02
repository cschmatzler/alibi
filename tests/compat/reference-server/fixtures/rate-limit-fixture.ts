import { generateId } from "@better-auth/core/utils/id";
import { createKyselyAdapter, kyselyAdapter } from "@better-auth/kysely-adapter";
import { type BetterAuthOptions, betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
/** Installed Source policies exercised through actual authentication mutations. */
import Database from "better-sqlite3";

export async function createRateLimitFixture(base: BetterAuthOptions) {
  // Share the actual SQL connection provider across concurrent auth instances.
  const actual = await createKyselyAdapter(base);
  if (!actual.kysely) throw new Error("real SQLite Kysely connection required");
  const concurrentDatabase = kyselyAdapter(actual.kysely, { type: "sqlite" });
  const serialDatabase = new Database(":memory:");
  let customIds = 0;
  const shared = new Map<string, { value: string; expiresAt: number }>();
  const secondary = {
    async get(key: string) {
      const row = shared.get(key);
      return row && row.expiresAt > Date.now() ? row.value : null;
    },
    async set(key: string, value: string, ttl: number) {
      shared.set(key, { value, expiresAt: Date.now() + ttl * 1000 });
    },
    async delete(key: string) {
      shared.delete(key);
    },
    async increment(key: string, ttl: number) {
      const row = shared.get(key);
      const count = row && row.expiresAt > Date.now() ? Number(row.value) + 1 : 1;
      shared.set(key, {
        value: String(count),
        expiresAt: count === 1 ? Date.now() + ttl * 1000 : row!.expiresAt,
      });
      return count;
    },
  };
  const failureEvents: string[] = [];
  let failureMode = "normal";
  const failureStorage: NonNullable<BetterAuthOptions["secondaryStorage"]> = {
    async get(key) {
      failureEvents.push("get");
      return secondary.get(key);
    },
    async set(key, value, ttl) {
      failureEvents.push("set");
      return secondary.set(key, value, ttl ?? 60);
    },
    async delete(key) {
      failureEvents.push("delete");
      return secondary.delete(key);
    },
  };
  const failingIncrement = async (key: string, ttl?: number) => {
    failureEvents.push("increment");
    if (failureMode === "throws") throw new Error("Application counter unavailable");
    return secondary.increment(key, ttl ?? 60);
  };
  failureStorage.increment = failingIncrement;
  const customRows = new Map<string, { count: number; lastRequest: number }>();
  let customFailure = false;
  const customStorage = {
    async consume(key: string, rule: { window: number; max: number }) {
      if (customFailure) throw new Error("Application quota storage failed");
      const now = Date.now();
      const row = customRows.get(key);
      if (row && now - row.lastRequest < rule.window * 1000 && row.count >= rule.max) {
        return {
          allowed: false,
          retryAfter: Math.ceil((row.lastRequest + rule.window * 1000 - now) / 1000),
        };
      }
      customRows.set(key, {
        count: row && now - row.lastRequest < rule.window * 1000 ? row.count + 1 : 1,
        lastRequest: now,
      });
      return { allowed: true, retryAfter: null };
    },
  };
  const profiles = new Map(
    [
      "ordered",
      "default",
      "pinned-default",
      "pinned-one",
      "pinned-custom",
      "custom",
      "custom-memory",
      "database-first",
      "database-second",
      "database-custom-id",
      "database-uuid-id",
      "database-serial-id",
      "secondary-a",
      "secondary-b",
      "secondary-failure",
      "concurrent-memory",
      "concurrent-secondary-a",
      "concurrent-secondary-b",
    ].map((name) => {
      const profile = `rate-limit-${name}`;
      const pinned = name.startsWith("pinned-");
      const persistent = name.startsWith("database-") || name === "pinned-custom";
      let generateRecordId = base.advanced?.database?.generateId;
      if (name === "database-custom-id") {
        generateRecordId = ({ model, size }) =>
          model === "rateLimit" && size === undefined
            ? `configured-quota-${++customIds}`
            : generateId(size);
      } else if (name === "database-uuid-id") {
        generateRecordId = "uuid";
      } else if (name === "database-serial-id") {
        generateRecordId = "serial";
      }
      return [
        profile,
        betterAuth({
          ...base,
          plugins: (base.plugins ?? []).filter((plugin) => plugin.id === "email-otp"),
          basePath: `/__test/profiles/${profile}/api/auth`,
          ...(name === "database-serial-id" ? { database: serialDatabase } : {}),
          advanced: {
            ...base.advanced,
            database: {
              ...base.advanced?.database,
              generateId: generateRecordId,
            },
          },
          ...(name.includes("secondary")
            ? { secondaryStorage: name === "secondary-failure" ? failureStorage : secondary }
            : {}),
          ...(name.startsWith("concurrent-")
            ? {
                database: concurrentDatabase,
                session: { ...base.session, storeSessionInDatabase: true },
                emailVerification: { ...base.emailVerification, sendOnSignUp: false },
                plugins: [],
              }
            : {}),
          rateLimit: {
            enabled: true,
            storage:
              name === "secondary-a"
                ? undefined
                : persistent
                  ? "database"
                  : name.includes("secondary") || name === "custom"
                    ? "secondary-storage"
                    : "memory",
            ...(name === "custom" ? { customStorage } : {}),
            window: pinned ? 10 : 60,
            max: name === "ordered" || name === "pinned-one" ? 1 : pinned ? 20 : 10000,
            ...(name === "pinned-custom"
              ? {
                  customRules: {
                    "/sign-in/*": { window: 10, max: 2 },
                    "/sign-up/email": { window: 10, max: 3 },
                    "/get-session": false,
                  },
                }
              : {}),
            ...(name.startsWith("database-")
              ? {
                  customRules: {
                    "/get-session": { window: name.endsWith("-id") ? 60 : 1, max: 2 },
                    "/ok": { window: 150, max: 2 },
                  },
                }
              : {}),
            ...(name.includes("secondary") || name.startsWith("custom")
              ? { customRules: { "/get-session": { window: 1, max: 2 }, "/list-sessions": false } }
              : {}),
            ...(name === "secondary-failure"
              ? {
                  customRules: {
                    "/sign-up/email": (request: Request) =>
                      request.headers.get("x-rate-bypass") === "yes"
                        ? false
                        : { window: 60, max: 2 },
                  },
                }
              : {}),
            ...(name.startsWith("concurrent-")
              ? { customRules: { "/sign-up/email": { window: 60, max: 3 } } }
              : {}),
            ...(name === "ordered"
              ? {
                  customRules: {
                    "/sign-up/*": { window: 60, max: 2 },
                    "/sign-up/email": { window: 60, max: 4 },
                    "/get-session": async (request, inherited) =>
                      request.headers.get("x-rate-bypass") === "yes"
                        ? false
                        : {
                            ...inherited,
                            max: 1,
                            window:
                              request.headers.get("x-rate-zero") === "yes" ? 0 : inherited.window,
                          },
                    "/list-sessions": false,
                  },
                }
              : {}),
          },
        }),
      ] as const;
    }),
  );
  const databaseAuth = profiles.get("rate-limit-database-first")!;
  const context = await databaseAuth.$context;
  await (await getMigrations(context.options)).runMigrations();
  const serial = await profiles.get("rate-limit-database-serial-id")!.$context;
  await (await getMigrations(serial.options)).runMigrations();
  return {
    async reset() {
      customRows.clear();
      customFailure = false;
      customIds = 0;
      await context.adapter.deleteMany({ model: "rateLimit", where: [] });
      await serial.adapter.deleteMany({ model: "rateLimit", where: [] });
    },
    async handle(request: Request) {
      const url = new URL(request.url);
      if (url.pathname === "/__test/rate-limit-secondary/failure") {
        if (request.method === "POST") {
          failureMode = (await request.json()).mode;
          if (failureMode === "missing") delete failureStorage.increment;
          else failureStorage.increment = failingIncrement;
          failureEvents.length = 0;
        }
        return Response.json({ events: failureEvents.splice(0) });
      }
      if (url.pathname === "/__test/rate-limit-custom/control") {
        if (request.method === "POST") customFailure = (await request.json()).failure;
        return Response.json({
          failure: customFailure,
          rows: [...customRows].map(([key, row]) => ({
            key,
            ...row,
            lastRequest: new Date(row.lastRequest).toISOString(),
          })),
        });
      }
      if (url.pathname === "/__test/rate-database-control" && request.method === "POST") {
        const { action, rows } = await request.json();
        if (!(base.database instanceof Database)) {
          throw new Error("Fixture requires SQLite database");
        }
        if (action === "seed") {
          const now = Date.now();
          const insert = base.database.prepare(
            'INSERT INTO "rateLimit" ("id", "key", "count", "lastRequest") VALUES (?, ?, ?, ?)',
          );
          for (const { key, count, ageMs } of rows) {
            insert.run(`fixture-${key}`, key, count, now - ageMs);
          }
          return Response.json({ status: true });
        }
        base.database.exec(
          action === "disable"
            ? 'ALTER TABLE "rateLimit" RENAME TO "fixtureRateLimitHeld"'
            : 'ALTER TABLE "fixtureRateLimitHeld" RENAME TO "rateLimit"',
        );
        return Response.json({ status: true });
      }
      if (url.pathname === "/__test/rate-database-state") {
        const selected = url.searchParams.get("mode") === "serial" ? serial : context;
        const rows = await selected.adapter.findMany({
          model: "rateLimit",
          sortBy: { field: "key", direction: "asc" },
        });
        return Response.json(
          rows.map((row: any) => ({
            id: row.id,
            key: row.key,
            count: row.count,
            lastRequest: Number(row.lastRequest),
          })),
        );
      }
      if (url.pathname === "/__test/rate-limit-secondary/control") {
        return Response.json({ value: await secondary.get(url.searchParams.get("key")!) });
      }
      for (const [profile, auth] of profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${profile}/api/auth/`)) {
          return auth.handler(request);
        }
      }
      return null;
    },
  };
}
