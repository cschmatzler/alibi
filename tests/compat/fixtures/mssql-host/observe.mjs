import { readFile } from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";
import { apiKey } from "@better-auth/api-key";
import { diffSchema } from "@better-auth/core/db/internal";
import { getMssqlSchema, toIntrospectedTables, toPhysicalSchema } from "@better-auth/kysely-adapter";
import { oauthProvider } from "@better-auth/oauth-provider";
import { scim } from "@better-auth/scim";
import { sso } from "@better-auth/sso";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { getOrgAdapter, jwt, organization } from "better-auth/plugins";
import { Kysely, MssqlDialect } from "kysely";
import * as tarn from "tarn";
import * as tedious from "tedious";

const config = JSON.parse(process.env.ALIBI_MSSQL_TEST_CONFIG);
const mode = process.argv[2];
const db = new Kysely({
  dialect: new MssqlDialect({
    tarn: { ...tarn, options: { max: 2, min: 0 } },
    tedious: {
      ...tedious,
      connectionFactory: () => new tedious.Connection({
        server: config.host,
        authentication: {
          type: "default",
          options: { userName: config.username, password: config.password },
        },
        options: {
          database: config.database,
          port: config.port ?? 1433,
          encrypt: true,
          trustServerCertificate: config.trustServerCertificate ?? false,
        },
      }),
    },
  }),
});

async function observeSchema(schema) {
  if (!/^alibi_[0-9]+_[0-9]+$/.test(schema)) throw new Error("Missing SQL Server test schema");
  const defaultSchema = await getMssqlSchema(db);
  const allTables = await db.introspection.getTables();
  const tables = allTables.filter((table) => table.schema === schema);
  const expected = toPhysicalSchema(db, {
    users: {
      schema,
      fields: { label: { type: "string" }, missing: { type: "string" } },
    },
    [schema]: { fields: {} },
    nonexistent: { schema, fields: {} },
  });
  for (const [name, table] of Object.entries(expected)) {
    table.schema ??= [defaultSchema, "dbo"].find((candidate) =>
      allTables.some((actual) => actual.name === name && actual.schema === candidate)) ?? "";
  }
  const findings = diffSchema(expected, toIntrospectedTables(allTables));
  return { defaultSchema, tables, findings };
}

async function observeCoreFields() {
  const schema = await getMssqlSchema(db);
  const names = {
    user: "sourceConfiguredCoreUser", session: "sourceConfiguredCoreSession",
    account: "sourceConfiguredCoreAccount", verification: "sourceConfiguredCoreVerification",
  };
  const options = (upgrade, unsafe = false) => ({
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    advanced: { database: { generateId: "uuid" } },
    user: { modelName: names.user, additionalFields: {
      enabled: {
        type: "boolean", required: false, fieldName: "fixture enabled", defaultValue: true,
        transform: { output: (value) => {
          if (value != null && typeof value !== "number") throw new Error("Expected a numeric boolean cell");
          return value === 0 ? 2 : value;
        } },
      },
      ...(upgrade && { note: { type: "string", required: true, fieldName: "fixture_note", defaultValue: "owner's note" } }),
      ...(unsafe && { cannotBackfill: { type: "string", required: true } }),
    } },
    session: { modelName: names.session, additionalFields: {
      tags: {
        type: "string[]", required: false, fieldName: "fixture_tags", defaultValue: ["browser"],
        transform: { output: (value) => {
          if (typeof value !== "string") throw new Error("Expected a SQL Server array cell");
          return value;
        } },
      },
      markedAt: {
        type: "date", required: false, fieldName: "fixture_marked_at",
        defaultValue: () => new Date("2026-02-03T04:05:06.789Z"),
      },
    } },
    account: { modelName: names.account, additionalFields: {
      settings: { type: "json", required: false, fieldName: "fixture_settings", defaultValue: { region: "west" } },
    } },
    verification: { modelName: names.verification },
  });
  const layout = async () => {
    const tables = await db.introspection.getTables();
    return Object.fromEntries(["user", "session", "account"].map((model) => {
      const { columns } = tables.find((row) => row.name === names[model] && row.schema === schema);
      return [model, Object.fromEntries(columns.filter(({ name }) => name.startsWith("fixture"))
        .map(({ name, dataType, isNullable, hasDefaultValue }) => [name, [dataType, isNullable, hasDefaultValue]]))];
    }));
  };
  const oldId = "source-configured-core-legacy";
  try {
    await (await getMigrations(options(false))).runMigrations();
    const fresh = await layout();
    await db.insertInto(names.user).values({
      id: oldId, name: "Retained user", email: "legacy-core-fields@example.test", emailVerified: 0,
    }).execute();
    let unsafeRejected = false;
    try {
      await getMigrations(options(true, true));
    } catch (error) {
      unsafeRejected = String(error.message).includes("cannotBackfill");
    }
    await (await getMigrations(options(true))).runMigrations();
    const upgraded = await layout();
    await db.schema.alterTable(names.user).addColumn("enabled", "smallint", (column) => column.defaultTo(0)).execute();
    const { adapter } = await betterAuth(options(true)).$context;
    const retained = await adapter.findOne({ model: "user", where: [{ field: "id", value: oldId }] });
    const user = await adapter.create({
      model: "user", data: { name: "Configured fields", email: "source-core-fields@example.test", emailVerified: false },
    });
    const disabled = await adapter.update({
      model: "user", where: [{ field: "id", value: user.id }], update: { enabled: false },
    });
    const session = await adapter.create({
      model: "session",
      data: {
        token: "source-core-fields-session", userId: user.id,
        expiresAt: new Date(Date.now() + 3_600_000), updatedAt: new Date(),
      },
    });
    const account = await adapter.create({
      model: "account",
      data: { userId: user.id, accountId: "source-core-fields-account", providerId: "fixture", updatedAt: new Date() },
    });
    return {
      fresh, upgraded, backfilled: retained.note, enabled: user.enabled, disabled: disabled.enabled,
      newNote: user.note, tags: session.tags, markedAt: session.markedAt, settings: account.settings, unsafeRejected,
    };
  } finally {
    for (const model of ["account", "session", "verification", "user"]) {
      await db.withSchema(schema).schema.dropTable(names[model]).ifExists().execute();
    }
  }
}

async function observeVerification() {
  const { adapter, internalAdapter } = await betterAuth({
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    advanced: { database: { generateId: "uuid" } },
    plugins: [jwt()],
  }).$context;
  const generation = "source-generation";
  const created = new Date(Date.now() - 60_000);
  const expiresAt = new Date(created.getTime() + 3_600_000);
  for (const [value, offset] of [["older", 0], ["latest", 1000]]) {
    const timestamp = new Date(created.getTime() + offset);
    await internalAdapter.createVerificationValue({
      identifier: generation, value, expiresAt, createdAt: timestamp, updatedAt: timestamp,
    });
  }
  const winners = (await Promise.all([
    internalAdapter.consumeVerificationValue(generation),
    internalAdapter.consumeVerificationValue(generation),
  ])).filter((value) => value !== null);
  const reservation = { identifier: "source-reserved", value: "reservation-value", expiresAt };
  const reservations = [
    internalAdapter.reserveVerificationValue(reservation),
    internalAdapter.reserveVerificationValue(reservation),
  ];
  const owner = await internalAdapter.createUser({
    name: "SQL Server fixture", email: "SOURCE-SQL-SERVER@EXAMPLE.TEST", emailVerified: false,
  }, { method: "email-password" });
  const renamed = await internalAdapter.updateUser(owner.id, { name: "Renamed fixture" });
  const userFilter = [{ field: "email", value: owner.email }];
  const users = await internalAdapter.listUsers(1, 0, { field: "name", direction: "asc" }, userFilter);
  await internalAdapter.createAccount({
    accountId: owner.id, userId: owner.id, providerId: "credential", password: "fixture-password-hash",
  });
  const oauth = {
    accountId: "source-subject", userId: owner.id, providerId: "source-fixture", accessToken: "first",
    refreshToken: "refresh", accessTokenExpiresAt: expiresAt,
  };
  const account = await internalAdapter.createAccount(oauth);
  const updated = await internalAdapter.updateAccount(account.id, { accessToken: null });
  const linked = await internalAdapter.findAccountByKey({ providerId: oauth.providerId, accountId: oauth.accountId });
  const credential = await internalAdapter.findCredentialAccount(owner.id);
  await internalAdapter.createAccount(oauth);
  let duplicateRejected = false;
  try {
    await internalAdapter.findAccountByKey({ providerId: oauth.providerId, accountId: oauth.accountId });
  } catch (error) {
    duplicateRejected = String(error.message).includes("Multiple accounts match the same accountId");
  }
  const session = await internalAdapter.createSession(owner.id, false, {
    token: "source-session", ipAddress: "203.0.113.17", expiresAt,
  }, true);
  const refreshedExpiry = new Date(expiresAt.getTime() + 60_000);
  const refreshed = await internalAdapter.updateSession(session.token, { expiresAt: refreshedExpiry });
  const found = await internalAdapter.findSession(session.token);
  const listed = await internalAdapter.listSessions(owner.id, { onlyActiveSessions: true });
  await internalAdapter.deleteSession(session.token);
  const key = await adapter.create({
    model: "jwks",
    data: { publicKey: "source-public", privateKey: "source-private", createdAt: created,
      expiresAt, alg: "EdDSA", crv: "Ed25519" },
  });
  const reloadedKey = await adapter.findOne({ model: "jwks", where: [{ field: "id", value: key.id }] });
  return {
    winners: winners.map(({ value }) => value),
    hasOlderGeneration: (await internalAdapter.findVerificationValue(generation)) !== null,
    reservationWinners: (await Promise.all(reservations)).filter(Boolean).length,
    user: {
      normalized: owner.email === "source-sql-server@example.test",
      renamed: renamed.name,
      verified: renamed.emailVerified,
      listed: users.length,
      total: await internalAdapter.countTotalUsers(userFilter),
    },
    keyring: {
      matched: reloadedKey.publicKey === "source-public" && reloadedKey.privateKey === "source-private",
      algorithm: reloadedKey.alg,
      curve: reloadedKey.crv,
      expiryRoundTrips: reloadedKey.expiresAt.getTime() === expiresAt.getTime(),
    },
    account: {
      cleared: updated.accessToken === null,
      refreshToken: updated.refreshToken,
      expiryRoundTrips: linked.accessTokenExpiresAt.getTime() === expiresAt.getTime(),
      credentialLinked: credential.accountId === owner.id,
      duplicateRejected,
      owned: (await internalAdapter.findAccounts(owner.id)).length,
    },
    session: {
      ipAddress: found.session.ipAddress,
      ownerLinked: found.user.id === owner.id,
      refreshed: refreshed.expiresAt.getTime() === refreshedExpiry.getTime(),
      listed: listed.length,
      deleted: (await internalAdapter.findSession(session.token)) === null,
    },
  };
}

async function observeOrganization() {
  const options = { teams: { enabled: true }, dynamicAccessControl: { enabled: true } };
  const context = await betterAuth({
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    advanced: { database: { generateId: "uuid" } },
    plugins: [organization(options)],
  }).$context;
  const { adapter, internalAdapter } = context;
  const orgAdapter = getOrgAdapter(context, options);
  const createUser = (name) => internalAdapter.createUser({
    name,
    email: `${name.toLowerCase()}-source-mssql@example.test`,
    emailVerified: false,
  }, { method: "email-password" });
  const [owner, guest, alternate] = await Promise.all(["Owner", "Guest", "Alternate"].map(createUser));
  const org = await orgAdapter.createOrganization({ organization: {
    name: "Parity organization", slug: "source-organization", createdAt: new Date(), metadata: { region: "west" },
  } });
  const organizationId = org.id;
  for (const [user, role] of [[owner, "owner"], [guest, "member,auditor"], [alternate, "member,auditor-extra"]]) {
    await orgAdapter.createMember({ organizationId, userId: user.id, role });
  }
  const { members, total } = await orgAdapter.listMembers({
    organizationId, limit: 1, offset: 1, sortBy: "role", sortOrder: "desc",
    filter: { field: "role", value: "auditor", operator: "contains" },
  });
  const role = await adapter.create({ model: "organizationRole", data: {
    organizationId, role: "auditor",
    permission: JSON.stringify({ team: ["read"], 10: ["ten"], organization: ["read"], 2: ["two"] }),
  } });
  const persistedRole = await adapter.findOne({
    model: "organizationRole", where: [{ field: "id", value: role.id }],
  });
  const updated = await orgAdapter.updateOrganization(organizationId, { metadata: null });
  const team = await orgAdapter.createTeam({ organizationId, name: "Restricted", createdAt: new Date() });
  const seatInputs = [guest, alternate].map(({ id: userId }) => ({
    teamId: team.id, userId, maximumMembersPerTeam: 1,
  }));
  const first = await orgAdapter.addTeamMemberWithLimit(seatInputs[0]);
  const second = await orgAdapter.addTeamMemberWithLimit(seatInputs[1]);
  const repeated = await orgAdapter.addTeamMemberWithLimit({
    ...seatInputs[0], maximumMembersPerTeam: 0,
  });
  const countTeamMembers = () => adapter.count({
    model: "teamMember", where: [{ field: "teamId", value: team.id }],
  });
  const beforeRelease = await countTeamMembers();
  await orgAdapter.removeTeamMember({ teamId: team.id, userId: guest.id });
  const afterRelease = await countTeamMembers();
  const durable = await db.selectFrom("team").select("memberCount").where("id", "=", team.id).executeTakeFirstOrThrow();
  const expired = await orgAdapter.createInvitation({
    invitation: { organizationId, email: "expired@example.test", role: "member", teamIds: [], expiresAt: new Date(Date.now() - 60_000) },
    user: owner,
  });
  const offered = await orgAdapter.createInvitation({
    invitation: { organizationId, email: "offered@example.test", role: "member", teamIds: [team.id] },
    user: owner,
  });
  const transitions = await Promise.all(["accepted", "rejected"].map((status) =>
    orgAdapter.updateInvitation({ invitationId: offered.id, fromStatus: "pending", status })));
  const expiredPage = await adapter.findMany({ model: "invitation", where: [
    { field: "organizationId", value: organizationId },
    { field: "email", value: expired.email },
    { field: "status", value: "pending" },
  ] });
  const expiredFound = await orgAdapter.findPendingInvitation({ email: expired.email.toUpperCase(), organizationId });
  await orgAdapter.deleteOrganization(organizationId);
  return {
    metadata: org.metadata,
    patchNull: updated.metadata === null,
    members: members.map(({ role }) => role),
    total,
    role: persistedRole.permission,
    seats: [first, second].filter(({ status }) => status === "added").length,
    repeated: repeated.status === "added" && repeated.member.id === first.member.id,
    released: beforeRelease - afterRelease,
    countAfterRelease: durable.memberCount,
    transitions: transitions.filter(Boolean).length,
    expiredIncludedInPage: expiredPage.length === 1,
    expiredFound: expiredFound.length > 0,
  };
}

async function observeOrganizationJoins() {
  const { id: userId } = await db.selectFrom("user").select("id")
    .where("email", "=", "sql-join-owner@example.test").executeTakeFirstOrThrow();
  const options = { teams: { enabled: true } };
  const observe = async (joins) => {
    const createAuth = (defaultFindManyLimit) => betterAuth({
      baseURL: "http://fixture.example.test",
      database: { type: "mssql", db, transaction: true },
      secret: "local-sql-server-parity-secret-for-verification",
      logger: { disabled: true },
      advanced: { database: { generateId: "uuid", defaultFindManyLimit, joins } },
      plugins: [organization(options)],
    });
    const pages = [];
    for (const limit of [0, 1, 100]) {
      const adapter = getOrgAdapter(await createAuth(limit).$context, options);
      pages.push({
        organizations: (await adapter.listOrganizations(userId)).map(({ id }) => id),
        teams: (await adapter.listTeamsByUser({ userId })).map(({ id }) => id),
      });
    }
    const auth = createAuth(100);
    const invitations = await auth.api.listUserInvitations({
      query: { email: "SQL-JOIN-INVITEE@EXAMPLE.TEST" },
    });
    const { internalAdapter } = await auth.$context;
    const matches = await internalAdapter.findSessions([
      "join-live-token", "join-expired-token", "join-live-token", "missing-token",
    ]);
    const padded = await internalAdapter.findSessions(["join-live-token "]);
    return {
      pages,
      invitationOrganizations: invitations.map(({ organizationName }) => organizationName),
      sessions: matches.map(({ session }) => session.token).sort(),
      paddedSessions: padded.length,
    };
  };
  const native = await observe(true);
  const fallback = await observe(false);
  if (JSON.stringify(native) !== JSON.stringify(fallback)) {
    throw new Error("SQL Server native and fallback organization joins returned different results");
  }
  return native;
}

async function observeApiKey() {
  const auth = betterAuth({
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    advanced: { database: { generateId: "uuid" } },
    plugins: [apiKey({ enableMetadata: true })],
  });
  const { adapter, internalAdapter } = await auth.$context;
  const owner = await internalAdapter.createUser({
    name: "API key owner", email: "api-key-source-mssql@example.test", emailVerified: false,
  }, { method: "email-password" });
  const key = await auth.api.createApiKey({ body: {
    userId: owner.id, name: "Quota", prefix: "par_", remaining: 3,
    rateLimitEnabled: true, rateLimitTimeWindow: 60_000, rateLimitMax: 1,
    metadata: { kind: "probe" },
  } });
  const permitted = await auth.api.verifyApiKey({ body: { key: key.key } });
  if (!permitted.valid) throw new Error(`The first API key verification failed: ${permitted.error?.code}`);
  const denied = await auth.api.verifyApiKey({ body: { key: key.key } });
  const current = await adapter.findOne({ model: "apikey", where: [{ field: "id", value: key.id }] });
  return {
    startLength: current.start?.length,
    metadata: current.metadata,
    deniedByRate: denied.error?.code === "RATE_LIMITED" && denied.error.details?.tryAgainIn > 0,
    remainingAfterDenial: current.remaining,
    requestsAfterDenial: current.requestCount,
    hasLastRequest: current.lastRequest !== null,
  };
}

async function observeMappedApiKey(serial) {
  const table = serial ? "mappedApiKeySerial]" : "mappedApiKey]";
  const fields = {
    name: "credential_label]", key: "credential_digest", configId: "credential_config",
    referenceId: "credential_owner", metadata: "credential metadata", remaining: "uses_left",
    lastRequest: "last_used_at", rateLimitMax: "limit_max", rateLimitTimeWindow: "limit_window",
    rateLimitEnabled: "limit_enabled", requestCount: "requests_used",
    refillAmount: "refill_size", refillInterval: "refill_interval", lastRefillAt: "refilled_at",
    expiresAt: "expires_at", createdAt: "created_at", updatedAt: "updated_at",
  };
  const baseURL = "http://fixture.example.test";
  const options = {
    baseURL,
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    logger: { disabled: true },
    advanced: { database: { generateId: serial ? "serial" : "uuid" } },
    plugins: [apiKey({ enableMetadata: true }, { schema: { apikey: { modelName: table, fields } } })],
  };
  const schema = await getMssqlSchema(db);
  try {
    await (await getMigrations(options)).runMigrations();
    const auth = betterAuth(options);
    const signup = await auth.api.signUpEmail({ returnHeaders: true, body: {
      name: "Fixture owner", email: `source-mapped-mssql-${serial}@example.test`,
      password: "local-password-12345",
    } });
    const owner = signup.response.user.id;
    const cookie = signup.headers.getSetCookie().find((entry) => entry.startsWith("better-auth.session_token="));
    const headers = { origin: baseURL, cookie: cookie.split(";", 1)[0] };
    const created = await auth.api.createApiKey({ body: {
      userId: owner, name: "Mapped key", remaining: 3, metadata: { scope: "native" },
    } });
    await (await getMigrations(options)).runMigrations();
    const second = await auth.api.createApiKey({ headers, body: { name: "Another key" } });
    const admitted = await auth.api.verifyApiKey({ body: { key: created.key } });
    await auth.api.updateApiKey({ headers, body: { keyId: created.id, name: "Renamed key" } });
    const fetched = await auth.api.getApiKey({ headers, query: { id: created.id } });
    const listed = await auth.api.listApiKeys({ headers, query: { sortBy: "name", sortDirection: "desc" } });
    const stored = await db.selectFrom(table).selectAll().where("id", "=", created.id).executeTakeFirstOrThrow();
    const { columns } = (await db.introspection.getTables()).find((row) => row.name === table && row.schema === schema);
    const { rows: indexes } = await db.executeQuery({
      sql: `SELECT i.name AS name, c.name AS field FROM sys.indexes AS i
        JOIN sys.tables AS t ON i.object_id = t.object_id
        JOIN sys.schemas AS s ON s.schema_id = t.schema_id
        JOIN sys.index_columns AS ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id
        JOIN sys.columns AS c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
        WHERE s.name = @1 AND t.name = @2 AND i.is_primary_key = 0 AND ic.key_ordinal > 0`,
      parameters: [schema, table],
    });
    const deleted = await auth.api.deleteApiKey({ headers, body: { keyId: created.id } });
    await auth.api.deleteApiKey({ headers, body: { keyId: second.id } });
    return {
      columns: columns.map(({ name, dataType, isNullable, isAutoIncrementing }) =>
        [name, dataType, isNullable, isAutoIncrementing]).sort(),
      indexes: Object.fromEntries(indexes.map(({ name, field }) => [name, field])),
      createdName: created.name,
      admitted: admitted.valid && admitted.key?.referenceId === owner,
      publicFields: Object.keys(fetched).sort(),
      publicRemaining: fetched.remaining,
      listedNames: listed.apiKeys.map(({ name }) => name),
      storedName: stored[fields.name],
      ownerMatches: stored[fields.referenceId] === owner,
      digestStored: typeof stored[fields.key] === "string" && stored[fields.key] !== created.key,
      metadata: JSON.parse(stored[fields.metadata]),
      storedRemainingMatches: stored[fields.remaining] === 2,
      lastUsedStored: stored[fields.lastRequest] instanceof Date,
      deleted: deleted.success,
      remaining: (await db.selectFrom(table).select("id").execute()).length,
    };
  } finally {
    await db.withSchema(schema).schema.dropTable(table).ifExists().execute();
  }
}

async function observeOAuthReferences() {
  const sqlite = new DatabaseSync(":memory:");
  try {
    const migration = await getMigrations({
      database: sqlite,
      logger: { disabled: true },
      plugins: [jwt(), oauthProvider({ loginPage: "/login", consentPage: "/consent" })],
    });
    await migration.runMigrations();
    sqlite.exec("PRAGMA foreign_keys = ON");
    const sql = await readFile(new URL("./oauth-deletion.sql", import.meta.url), "utf8");
    return sql.split(";").map((statement) => statement.trim()).filter(Boolean).flatMap((statement) => {
      if (statement.startsWith("SELECT")) return sqlite.prepare(statement).all();
      sqlite.exec(statement);
      return [];
    });
  } finally {
    sqlite.close();
  }
}

async function observeOAuthProvider() {
  const { adapter, internalAdapter } = await betterAuth({
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    advanced: { database: { generateId: "uuid" } },
    plugins: [jwt(), oauthProvider({ loginPage: "/login", consentPage: "/consent" })],
  }).$context;
  const owner = await internalAdapter.createUser({
    name: "OAuth owner", email: "source-oauth-owner@example.test", emailVerified: false,
  }, { method: "email-password" });
  const createdAt = new Date();
  const expiresAt = new Date(createdAt.getTime() + 60_000);
  const resource = await adapter.create({ model: "oauthResource", data: {
    identifier: "https://source-oauth-resource.example.test", name: "Graph",
    allowedScopes: ["openid", "profile"], customClaims: { tenant: "blue" },
    createdAt, updatedAt: createdAt,
  } });
  const client = await adapter.create({ model: "oauthClient", data: {
    clientId: "source-mssql-oauth-client", userId: owner.id, name: "OAuth fixture",
    redirectUris: ["https://fixture.example.test/callback"], scopes: ["openid", "profile"],
    skipConsent: true, metadata: { label: "published" }, createdAt, updatedAt: createdAt,
  } });
  await adapter.create({ model: "oauthClientResource", data: {
    clientId: client.clientId, resourceId: resource.identifier, createdAt,
  } });
  const issued = await adapter.create({ model: "oauthRefreshToken", data: {
    token: "source-mssql-oauth-refresh", clientId: client.clientId, userId: owner.id, scopes: ["openid"],
    confirmation: { jkt: "fixture-thumbprint" }, createdAt, expiresAt,
  } });
  const rotate = (field, value) => adapter.incrementOne({
    model: "oauthRefreshToken", where: [{ field, value }, { field: "revoked", value: null }],
    increment: {}, set: { revoked: createdAt, rotatedAt: createdAt, rotationReplayExpiresAt: expiresAt },
  });
  const claims = await Promise.all([rotate("id", issued.id), rotate("token", issued.token)]);
  const rotated = await adapter.findOne({ model: "oauthRefreshToken", where: [{ field: "id", value: issued.id }] });
  return {
    scopes: client.scopes.join(" "), skipConsent: client.skipConsent,
    nativeRedirects: client.redirectUris, extension: client.metadata.label,
    resourceScopes: resource.allowedScopes, resourceClaims: resource.customClaims,
    resourceEnabled: resource.disabled === false, tokenConfirmation: rotated.confirmation,
    rotationWinners: claims.filter(Boolean).length,
  };
}

async function observeHttp() {
  const baseURL = "http://fixture.example.test";
  const auth = betterAuth({
    baseURL,
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    emailAndPassword: { enabled: true },
  });
  const send = (method, path, body, cookie) => auth.handler(new Request(`${baseURL}/api/auth${path}`, {
    method,
    headers: {
      origin: baseURL,
      ...(body && { "content-type": "application/json" }),
      ...(cookie && { cookie }),
    },
    body: body && JSON.stringify(body),
  }));
  const signup = await send("POST", "/sign-up/email", {
    email: "source-http-sql-server@example.test", name: "HTTP user", password: "local-password-12345",
  });
  const created = await signup.json();
  const cookie = signup.headers.getSetCookie().find((value) =>
    value.startsWith("better-auth.session_token="))?.split(";")[0];
  if (!cookie) throw new Error("Missing session cookie");
  const session = await send("GET", "/get-session", undefined, cookie);
  const authenticated = await session.json();
  const signedOut = await send("POST", "/sign-out", undefined, cookie);
  const after = await send("GET", "/get-session", undefined, cookie);
  const { internalAdapter } = await auth.$context;
  const account = await internalAdapter.findCredentialAccount(created.user.id);
  return {
    signup: signup.status, session: session.status, signout: signedOut.status, name: created.user.name,
    tokenMatches: authenticated?.session?.token === created.token,
    ownedCredential: account?.providerId === "credential" && account.userId === created.user.id,
    signedOut: (await after.json()) === null,
  };
}

async function observeManagedScim() {
  const auth = betterAuth({
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    advanced: { database: { generateId: "uuid" } },
    plugins: [scim({
      connections: [],
      managedConnections: { credentialHashSecret: "scim-fixture-secret-for-schema-only", maxActiveCredentials: 2 },
    })],
  });
  const provisioningDomainId = "mssql-managed-domain";
  const actorId = "operator";
  const scopes = ["scim.users.read"];
  const expiresAt = new Date(Date.now() + 86_400_000);
  const created = await auth.api.createSCIMManagedConnection({ body: {
    creationRequestId: "source-mssql-managed-create", provisioningDomainId, actorId, scopes, expiresAt,
  } });
  const selection = { connectionId: created.connection.connectionId, provisioningDomainId };
  await auth.api.rotateSCIMManagedCredential({ body: {
    ...selection, actorId, scopes, expiresAt,
  } });
  const state = await auth.api.revokeSCIMManagedCredential({ body: {
    ...selection, actorId, credentialId: created.credential.credentialId,
  } });
  const history = await auth.api.listSCIMManagedConnectionEvents({ body: {
    ...selection, limit: 3, offset: 1, sortDirection: "desc",
  } });
  const { adapter } = await auth.$context;
  const persisted = await adapter.findOne({ model: "scimManagedConnection", where: [
    { field: "connectionId", value: selection.connectionId },
  ] });
  return {
    revision: persisted.revision,
    status: state.connection.status,
    credentials: state.credentials.map(({ status }) => status).sort(),
    total: history.total,
    events: history.events.map(({ sequence, type }) => [sequence, type]),
  };
}

async function observeScimProtocol() {
  const baseURL = "http://fixture.example.test";
  const token = "source-mssql-provisioning-token";
  const auth = betterAuth({
    baseURL,
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    plugins: [scim({
      connections: [{
        id: "source-mssql-provisioning",
        provisioningDomainId: "mssql-provisioning-domain",
        credentials: [{ id: "fixture", token }],
      }],
    })],
  });
  const userSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
  const groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";
  const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
  const send = (method, path, body) => auth.handler(new Request(`${baseURL}/api/auth/scim/v2/${path}`, {
    method,
    headers: {
      origin: baseURL,
      authorization: `Bearer ${token}`,
      accept: "application/scim+json",
      ...(body && { "content-type": "application/scim+json" }),
    },
    body: body && JSON.stringify(body),
  }));
  const aliceBody = {
    schemas: [userSchema], userName: "source-scim-alice@example.test", displayName: "Alice", externalId: "wire-alice",
  };
  const alice = await send("POST", "Users", aliceBody);
  const { id: aliceId } = await alice.json();
  const bob = await send("POST", "Users", {
    schemas: [userSchema], userName: "source-scim-bob@example.test", displayName: "Bob",
  });
  const { id: bobId } = await bob.json();
  const eve = await send("POST", "Users", {
    schemas: [userSchema], userName: "source-scim-eve@example.test", displayName: "Eve",
  });
  const group = await send("POST", "Groups", {
    schemas: [groupSchema], displayName: "Reviewers", members: [{ value: aliceId }],
  });
  const { id: groupId } = await group.json();
  const groupPath = `Groups/${groupId}`;
  const full = await send("PATCH", groupPath, {
    schemas: [patchSchema],
    Operations: [
      { op: "replace", path: "displayName", value: "Readers" },
      { op: "add", path: "members", value: [{ value: bobId }] },
    ],
  });
  const fullState = await (await send("GET", groupPath)).json();
  const remove = await send("PATCH", groupPath, {
    schemas: [patchSchema], Operations: [{ op: "remove", path: `members[value eq "${bobId}"]` }],
  });
  const replaced = await send("PUT", `Users/${bobId}`, {
    schemas: [userSchema], userName: "source-scim-bob@example.test", displayName: "Bob updated", active: false,
  });
  const replacedUser = await replaced.json();
  const owner = (id) => db.selectFrom("scimUser").select("userId").where("id", "=", id).executeTakeFirstOrThrow();
  const originalOwner = await owner(aliceId);
  const deleted = await send("DELETE", `Users/${aliceId}`);
  const after = await (await send("GET", groupPath)).json();
  const recreated = await send("POST", "Users", aliceBody);
  const { id: newId } = await recreated.json();
  const recreatedOwner = await owner(newId);
  const groupDeleted = await send("DELETE", groupPath);
  const groupMissing = await send("GET", groupPath);
  return {
    statuses: [alice, bob, eve, group, full, remove, replaced, deleted, recreated, groupDeleted, groupMissing]
      .map(({ status }) => status),
    renamed: fullState.displayName,
    membersAfterFullPatch: fullState.members?.length ?? null,
    replacedName: replacedUser.displayName,
    active: replacedUser.active,
    removedFromGroup: Array.isArray(after.members) && after.members.length === 0,
    retainedOwner: originalOwner.userId === recreatedOwner.userId,
    newResource: aliceId !== newId,
  };
}

async function observeSsoMigration() {
  const table = "sourceSsoMigrationFixture";
  const schema = await getMssqlSchema(db);
  const options = (upgrade) => ({
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-parity-secret-for-verification",
    logger: { disabled: true },
    advanced: { database: { generateId: "uuid" } },
    plugins: [sso({
      domainVerification: { enabled: upgrade },
      schema: { ssoProvider: {
        modelName: table,
        fields: { providerId: "providerKey", domain: "tenantDomain", domainVerified: "domainCheck" },
        additionalFields: {
          label: { type: "string", required: true, fieldName: "display label", defaultValue: "application default" },
          ...(upgrade && { note: { type: "string", required: true, fieldName: "backfilledNote", defaultValue: "it's retained" } }),
        },
      } },
    })],
  });
  const layout = async () => {
    const tables = await db.introspection.getTables();
    return tables.find((row) => row.name === table && row.schema === schema).columns
      .filter(({ name }) => ["display label", "domainCheck", "backfilledNote"].includes(name))
      .map(({ name, dataType, isNullable, hasDefaultValue }) => [name, dataType, isNullable, hasDefaultValue]);
  };
  const migrate = async (upgrade) => (await getMigrations(options(upgrade))).runMigrations();
  try {
    await migrate(false);
    const fresh = await layout();
    const { id: userId } = await db.selectFrom("user").select("id").executeTakeFirstOrThrow();
    const { adapter } = await betterAuth(options(false)).$context;
    await adapter.create({
      model: "ssoProvider",
      data: { providerId: "source-mapped", userId, issuer: "https://provider.example.test", domain: "tenant.example.test" },
    });
    await migrate(true);
    const upgraded = await layout();
    const upgradedContext = await betterAuth(options(true)).$context;
    const where = [{ field: "providerId", value: "source-mapped" }];
    await upgradedContext.adapter.update({ model: "ssoProvider", where, update: { domainVerified: true } });
    const { label, note, domainVerified: verified } = await upgradedContext.adapter.findOne({ model: "ssoProvider", where });
    return { fresh, upgraded, label, note, verified };
  } finally {
    await db.withSchema(schema).schema.dropTable(table).ifExists().execute();
  }
}

async function observeMappedVerification() {
  const schema = await getMssqlSchema(db);
  const names = {
    user: "sourceMappedVerificationUser", session: "sourceMappedVerificationSession",
    account: "sourceMappedVerificationAccount", verification: "sourceMappedVerification",
  };
  const options = {
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-mapped-verification-secret",
    logger: { disabled: true },
    advanced: { database: { generateId: "uuid" } },
    user: { modelName: names.user },
    session: { modelName: names.session },
    account: { modelName: names.account },
    verification: { modelName: names.verification, fields: {
      identifier: "challengeKey", value: "secretValue", expiresAt: "deadline at",
      createdAt: "issuedAt", updatedAt: "changedAt",
    }, additionalFields: {
      label: {
        type: "string", required: false, fieldName: "label cell", defaultValue: () => "initial",
        transform: { input: (value) => `${value}:bound`, output: (stored) => ({ stored }) },
      },
      payload: { type: "json", required: false, transform: { output: (stored) => ({ stored }) } },
      labels: { type: "string[]", required: false },
      flag: { type: "boolean", required: false, transform: { output: (stored) => ({ stored }) } },
      rotated: { type: "string", required: false, onUpdate: () => "renewed" },
    } },
  };
  try {
    await (await getMigrations(options)).runMigrations();
    const { adapter, internalAdapter } = await betterAuth(options).$context;
    const identifier = "mapped-challenge";
    const expiresAt = new Date("2099-12-01T04:05:06.789Z");
    for (const [value, second] of [["older", 1], ["latest", 2]]) {
      const date = new Date(expiresAt);
      date.setUTCSeconds(second);
      await internalAdapter.createVerificationValue({ identifier, value, expiresAt, createdAt: date, updatedAt: date });
    }
    const filter = [{ field: "identifier", value: identifier }];
    const before = (await adapter.findMany({
      model: "verification", where: filter, sortBy: { field: "createdAt", direction: "desc" }, limit: 2,
    })).map((row) => row.value);
    await adapter.incrementOne({
      model: "verification", where: [...filter, { field: "value", value: "latest" }],
      increment: {}, set: { value: "claimed" },
    });
    const winners = (await Promise.all([
      internalAdapter.consumeVerificationValue(identifier),
      internalAdapter.consumeVerificationValue(identifier),
    ])).filter(Boolean).map((row) => row.value);
    const missing = await adapter.count({ model: "verification", where: filter }) === 0;
    const table = (await db.introspection.getTables())
      .find((table) => table.name === names.verification && table.schema === schema);
    const columns = Object.fromEntries(table.columns.map(({ name, dataType, isNullable, hasDefaultValue }) =>
      [name, [dataType, isNullable, hasDefaultValue]]));
    const extraIdentifier = "verification-extra-fields";
    const selected = ({ label, payload, labels, flag, rotated }) => ({ label, payload, labels, flag, rotated });
    const created = await internalAdapter.createVerificationValue({
      identifier: extraIdentifier, value: "proof", expiresAt,
      payload: { z: 1, a: [true, null] }, labels: ["a", "b"], flag: true, ignored: "unknown",
    });
    const updated = await internalAdapter.updateVerificationByIdentifier(extraIdentifier, {
      label: "changed", payload: null, flag: false,
    });
    const consumed = await internalAdapter.consumeVerificationValue(extraIdentifier);
    const additional = { created: selected(created), updated: selected(updated), consumed: selected(consumed) };
    return { before, winners, missing, columns, additional };
  } finally {
    for (const model of ["account", "session", "verification", "user"]) {
      await db.withSchema(schema).schema.dropTable(names[model]).ifExists().execute();
    }
  }
}

async function observeVerificationCacheSchema() {
  const schema = await getMssqlSchema(db);
  const names = {
    user: "sourceCacheSchemaUser", session: "sourceCacheSchemaSession",
    account: "sourceCacheSchemaAccount", verification: "sourceCacheSchemaVerification",
  };
  const secondaryStorage = {
    get: async () => null, getAndDelete: async () => null, set: async () => {}, delete: async () => {},
  };
  const options = (storeInDatabase) => ({
    baseURL: "http://fixture.example.test",
    database: { type: "mssql", db, transaction: true },
    secret: "local-sql-server-secondary-verification-secret",
    logger: { disabled: true },
    secondaryStorage,
    user: { modelName: names.user },
    session: { modelName: names.session, storeSessionInDatabase: true },
    account: { modelName: names.account },
    verification: { modelName: names.verification, storeInDatabase },
  });
  const hasVerification = async () => (await db.introspection.getTables()).some(
    (table) => table.name === names.verification && table.schema === schema,
  );
  try {
    await (await getMigrations(options(false))).runMigrations();
    const cacheOnly = await hasVerification();
    await (await getMigrations(options(true))).runMigrations();
    return { cacheOnly, mixed: await hasVerification() };
  } finally {
    for (const model of ["account", "session", "verification", "user"]) {
      await db.withSchema(schema).schema.dropTable(names[model]).ifExists().execute();
    }
  }
}

try {
  const observed = mode === "verification" ? await observeVerification()
    : mode === "verification-cache-schema" ? await observeVerificationCacheSchema()
    : mode === "mapped-verification" ? await observeMappedVerification()
    : mode === "core-fields" ? await observeCoreFields()
    : mode === "organization" ? await observeOrganization()
    : mode === "organization-joins" ? await observeOrganizationJoins()
    : mode === "api-key" ? await observeApiKey()
    : mode === "mapped-api-key" ? await observeMappedApiKey(false)
    : mode === "mapped-api-key-serial" ? await observeMappedApiKey(true)
    : mode === "oauth-provider" ? await observeOAuthProvider()
    : mode === "oauth-references" ? await observeOAuthReferences()
    : mode === "http" ? await observeHttp()
    : mode === "managed-scim" ? await observeManagedScim()
    : mode === "scim-protocol" ? await observeScimProtocol()
    : mode === "sso-migration" ? await observeSsoMigration()
    : await observeSchema(mode);
  process.stdout.write(JSON.stringify(observed));
} finally {
  await db.destroy();
}
