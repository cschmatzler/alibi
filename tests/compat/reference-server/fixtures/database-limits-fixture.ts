import { apiKey } from "@better-auth/api-key";
import { getCurrentAdapter, runWithTransaction } from "@better-auth/core/context";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { passkey } from "@better-auth/passkey";
import { sso } from "@better-auth/sso";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { jwt, organization } from "better-auth/plugins";

import limits from "../../fixtures/database-limits.json" with { type: "json" };
import { createDatabase } from "../sqlite";

async function observe(read: () => Promise<unknown[]>) {
  try {
    return (await read()).length;
  } catch (error) {
    if (
      error instanceof Error &&
      error.message === "datatype mismatch" &&
      "code" in error &&
      error.code === "SQLITE_MISMATCH"
    ) {
      return "SQLITE_MISMATCH";
    }
    throw error;
  }
}

export async function databaseLimitsFixture(base: BetterAuthOptions, url: URL) {
  const mode = url.searchParams.get("mode") ?? "";
  const engine = url.searchParams.get("engine");
  if (!Object.hasOwn(limits, mode) || (engine !== "sqlite" && engine !== "memory")) {
    return new Response(null, { status: 400 });
  }
  const raw = limits[mode as keyof typeof limits];
  const database = engine === "sqlite" ? createDatabase() : undefined;
  const options = {
    baseURL: base.baseURL,
    secret: base.secret,
    database:
      database ??
      memoryAdapter({
        user: [],
        session: [],
        account: [],
        apikey: [],
        verification: [],
        jwks: [],
        member: [],
        organization: [],
        passkey: [],
        ssoProvider: [],
      }),
    advanced: { database: { defaultFindManyLimit: raw === null ? undefined : Number(raw) } },
    plugins: [apiKey(), jwt(), organization(), passkey(), sso()],
  } satisfies BetterAuthOptions;
  try {
    if (database) await (await getMigrations(options)).runMigrations();
    const { internalAdapter, adapter } = await betterAuth(options).$context;
    const storedKeyId = await runWithTransaction(adapter, async () => {
      const current = await getCurrentAdapter(adapter);
      let lastId: string | undefined;
      for (let index = 0; index < 3; index++) {
        const key = await current.create<
          { publicKey: string; privateKey: string; createdAt: Date },
          { id: string }
        >({
          model: "jwks",
          data: {
            publicKey: `public-${index}`,
            privateKey: `private-${index}`,
            createdAt: new Date("2000-01-01"),
          },
        });
        lastId = key.id;
      }
      if (lastId === undefined) throw new Error("Missing fixture key");
      const key = await current.findOne<{ id: string }>({
        model: "jwks",
        where: [{ field: "id", value: lastId }],
      });
      if (key?.id !== lastId) throw new Error("Fixture key read failed in its transaction");
      return lastId;
    });
    const owners = [];
    for (let index = 0; index < 103; index++) {
      const email = `limit-${String(index).padStart(3, "0")}@fixture.test`;
      const user = await internalAdapter.createUser({ email, name: email });
      if (index >= 3) continue;
      owners.push(user.id);
      for (let row = 0; row < [0, 1, 3][index]!; row++) {
        await adapter.create({
          model: "apikey",
          data: {
            referenceId: user.id,
            configId: "default",
            name: `key-${row}`,
            key: `hash-${index}-${row}`,
            createdAt: new Date("2000-01-01"),
            updatedAt: new Date("2000-01-01"),
          },
        });
        await adapter.create({
          model: "passkey",
          data: {
            userId: user.id,
            credentialID: `credential-${index}-${row}`,
            publicKey: "fixture-public-key",
            counter: 0,
            deviceType: "singleDevice",
            backedUp: false,
            createdAt: new Date("2000-01-01"),
          },
        });
        await adapter.create({
          model: "ssoProvider",
          data: {
            userId: user.id,
            providerId: `provider-${index}-${row}`,
            domain: "fixture.test",
            issuer: "https://idp.fixture.test",
          },
        });
        await internalAdapter.createAccount({
          userId: user.id,
          providerId: "limit-fixture",
          accountId: `${index}-${row}`,
        });
        await adapter.create({
          model: "session",
          data: {
            userId: user.id,
            token: `session-${index}-${row}`,
            expiresAt: new Date(row === 0 ? "2000-01-01" : "2100-01-01"),
            createdAt: new Date("2000-01-01"),
            updatedAt: new Date("2000-01-01"),
          },
        });
      }
    }
    const groups = [];
    for (const [index, userId] of owners.entries()) {
      const { id: organizationId } = await adapter.create<
        { name: string; slug: string; createdAt: Date },
        { id: string }
      >({
        model: "organization",
        data: {
          name: `Organization ${index}`,
          slug: `org-${index}`,
          createdAt: new Date("2000-01-01"),
        },
      });
      for (const memberId of owners.slice(0, [0, 1, 3][index]!)) {
        await adapter.create({
          model: "member",
          data: {
            organizationId,
            userId: memberId,
            role: "owner",
            createdAt: new Date("2000-01-01"),
          },
        });
      }
      const where = [{ field: "userId", value: userId }];
      const transactional = (onlyActiveSessions: boolean) =>
        runWithTransaction(adapter, () =>
          internalAdapter.listSessions(userId, { onlyActiveSessions }),
        );
      groups.push({
        accounts: await observe(() => internalAdapter.findAccounts(userId)),
        accountsExplicit: await observe(() =>
          adapter.findMany({ model: "account", where, limit: 2 }),
        ),
        providers: await observe(() => adapter.findMany({ model: "ssoProvider", where })),
        providerCount: await adapter.count({ model: "ssoProvider", where }),
        passkeys: await observe(() => adapter.findMany({ model: "passkey", where })),
        members: await observe(() =>
          adapter.findMany({
            model: "member",
            where: [{ field: "organizationId", value: organizationId }],
          }),
        ),
        apiKeys: await observe(() =>
          adapter.findMany({
            model: "apikey",
            where: [{ field: "referenceId", value: userId }],
          }),
        ),
        sessions: await observe(() => internalAdapter.listSessions(userId)),
        sessionsActive: await observe(() =>
          internalAdapter.listSessions(userId, { onlyActiveSessions: true }),
        ),
        sessionsExplicit: await observe(() =>
          adapter.findMany({ model: "session", where, limit: 2 }),
        ),
        transaction: await observe(() => transactional(false)),
        transactionActive: await observe(() => transactional(true)),
        transactionExplicit: await observe(() =>
          runWithTransaction(adapter, async () =>
            (await getCurrentAdapter(adapter)).findMany({ model: "session", where, limit: 2 }),
          ),
        ),
      });
    }
    const sort = { field: "email", direction: "asc" } as const;
    return Response.json({
      groups,
      providers: await observe(() => adapter.findMany({ model: "ssoProvider" })),
      jwks: await observe(() => adapter.findMany({ model: "jwks" })),
      jwksTransaction: await observe(() =>
        runWithTransaction(adapter, async () =>
          (await getCurrentAdapter(adapter)).findMany({ model: "jwks" }),
        ),
      ),
      jwksCommitted:
        (
          await adapter.findOne<{ id: string }>({
            model: "jwks",
            where: [{ field: "id", value: storedKeyId }],
          })
        )?.id === storedKeyId,
      users: await observe(() => internalAdapter.listUsers(undefined, undefined, sort)),
      usersOffset: await observe(() => internalAdapter.listUsers(undefined, 2, sort)),
      usersExplicit: await observe(() => internalAdapter.listUsers(2, 1, sort)),
    });
  } finally {
    database?.close();
  }
}
