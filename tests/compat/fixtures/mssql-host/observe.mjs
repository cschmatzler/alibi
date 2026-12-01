import { apiKey } from "@better-auth/api-key";
import { diffSchema } from "@better-auth/core/db/internal";
import { getMssqlSchema, toIntrospectedTables, toPhysicalSchema } from "@better-auth/kysely-adapter";
import { oauthProvider } from "@better-auth/oauth-provider";
import { scim } from "@better-auth/scim";
import { betterAuth } from "better-auth";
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

try {
  const observed = mode === "verification" ? await observeVerification()
    : mode === "organization" ? await observeOrganization()
    : mode === "api-key" ? await observeApiKey()
    : mode === "oauth-provider" ? await observeOAuthProvider()
    : mode === "http" ? await observeHttp()
    : mode === "managed-scim" ? await observeManagedScim()
    : await observeSchema(mode);
  process.stdout.write(JSON.stringify(observed));
} finally {
  await db.destroy();
}
