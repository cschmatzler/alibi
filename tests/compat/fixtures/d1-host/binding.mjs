import { createInterface } from "node:readline";
import { apiKey } from "@better-auth/api-key";
import { createKyselyAdapter } from "@better-auth/kysely-adapter";
import { betterAuth } from "better-auth";
import { organization } from "better-auth/plugins";
import { Miniflare } from "miniflare";

const worker = new Miniflare({
  modules: true,
  script: "export default { fetch() { return new Response(null, { status: 404 }); } };",
  compatibilityDate: "2026-07-30",
  d1Databases: ["DB", "REFERENCE"],
});
const database = await worker.getD1Database("DB");
const { kysely, introspectIndexes, transaction, databaseType } = await createKyselyAdapter({ database });
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
const prepare = ({ sql, params }) => database.prepare(sql).bind(...params);
const baseURL = "http://fixture.example.test";
let organizationAuth;

async function organizationRequest({ method, path, body, cookie }) {
  if (!organizationAuth) {
    organizationAuth = betterAuth({
      baseURL,
      secret: "local-d1-parity-signing-secret-for-both-runtimes",
      database: await worker.getD1Database("REFERENCE"),
      emailAndPassword: { enabled: true },
      rateLimit: { enabled: false },
      logger: { disabled: true },
      plugins: [organization({
        teams: { enabled: true, defaultTeam: { enabled: false }, maximumMembersPerTeam: 1 },
      })],
    });
    await (await organizationAuth.$context).runMigrations();
  }
  const headers = { origin: baseURL };
  if (cookie) headers.cookie = cookie;
  if (body != null) headers["content-type"] = "application/json";
  const response = await organizationAuth.handler(new Request(`${baseURL}/api/auth${path}`, {
    method, headers, body: body == null ? undefined : JSON.stringify(body),
  }));
  const sessionCookie = response.headers.getSetCookie().find((entry) => entry.startsWith("better-auth.session_token="));
  const payload = await response.text();
  return { status: response.status, body: payload ? JSON.parse(payload) : null, cookie: sessionCookie?.split(";", 1)[0] };
}

async function observeAuth() {
  const reference = await worker.getD1Database("REFERENCE");
  const auth = betterAuth({
    baseURL,
    secret: "local-d1-parity-signing-secret-for-both-runtimes",
    database: reference,
    emailAndPassword: { enabled: true },
    logger: { disabled: true },
  });
  await (await auth.$context).runMigrations();
  const call = (path, init) => auth.handler(new Request(`${baseURL}/api/auth${path}`, init));
  const signup = await call("/sign-up/email", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "worker@example.test", name: "D1 User", password: "local-password-12345" }),
  });
  const created = await signup.json();
  const cookie = signup.headers.getSetCookie().find((entry) => entry.startsWith("better-auth.session_token="));
  if (!cookie) throw new Error(`The pinned D1 sign-up returned ${signup.status}`);
  const headers = { cookie: cookie.split(";", 1)[0], origin: baseURL };
  const session = await call("/get-session", { headers });
  const authenticated = await session.json();
  const signout = await call("/sign-out", { method: "POST", headers });
  const after = await call("/get-session", { headers });
  const account = await reference.prepare('SELECT "userId", "providerId" FROM "account"').first();
  return {
    signup: signup.status,
    session: session.status,
    signout: signout.status,
    name: created.user.name,
    email: authenticated.user.email,
    tokenMatches: authenticated.session.token === created.token,
    dateUsesUtcMilliseconds: /\.\d{3}Z$/.test(authenticated.session.createdAt),
    accountLinked: account.userId === created.user.id && account.providerId === "credential",
    signedOut: (await after.json()) === null,
  };
}

async function observeMappedApiKey() {
  const reference = await worker.getD1Database("REFERENCE");
  const auth = betterAuth({
    baseURL,
    secret: "local-d1-parity-signing-secret-for-both-runtimes",
    database: reference,
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    logger: { disabled: true },
    plugins: [apiKey({ enableMetadata: true }, { schema: { apikey: {
      modelName: "credential_records",
      fields: { name: "credential label", key: "credential_digest", referenceId: "credential_owner", metadata: "credential_metadata" },
    } } })],
  });
  const context = await auth.$context;
  await context.runMigrations();
  await context.runMigrations();
  const signup = await auth.api.signUpEmail({
    body: { email: "worker@example.test", name: "D1 User", password: "local-password-12345" },
    returnHeaders: true,
  });
  const sessionCookie = signup.headers.getSetCookie().find((entry) => entry.startsWith("better-auth.session_token="));
  if (!sessionCookie) throw new Error("Missing session cookie for mapped D1 key");
  const headers = { origin: baseURL, cookie: sessionCookie.split(";", 1)[0] };
  const created = await auth.api.createApiKey({ headers, body: { name: "Mapped key", metadata: { scope: "native" } } });
  const admitted = await auth.api.verifyApiKey({ body: { key: created.key } });
  await auth.api.updateApiKey({ headers, body: { keyId: created.id, name: "Renamed key" } });
  const { apiKeys } = await auth.api.listApiKeys({ headers });
  const stored = await reference.prepare(
    'SELECT "credential label" AS name, credential_digest AS digest, credential_owner AS owner, credential_metadata AS metadata FROM credential_records WHERE id = ?',
  ).bind(created.id).first();
  const tables = await reference.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('apikey', 'credential_records') ORDER BY name",
  ).all();
  const deleted = await auth.api.deleteApiKey({ headers, body: { keyId: created.id } });
  const remaining = await reference.prepare("SELECT COUNT(*) AS count FROM credential_records").first();
  return {
    tables: tables.results.map(({ name }) => name),
    createdName: created.name,
    admitted: admitted.valid && admitted.key?.referenceId === signup.response.user.id,
    listedNames: apiKeys.map(({ name }) => name),
    storedName: stored.name,
    ownerMatches: stored.owner === signup.response.user.id,
    digestStored: typeof stored.digest === "string" && stored.digest !== created.key,
    metadata: JSON.parse(stored.metadata),
    deleted: deleted.success,
    remaining: remaining.count,
  };
}
try {
  for await (const line of lines) {
    try {
      const { operation, statements, tables, request } = JSON.parse(line);
      let output;
      switch (operation) {
        case "query":
          output = await prepare(statements[0]).all();
          break;
        case "batch":
          output = await database.batch(statements.map(prepare));
          break;
        case "reference":
          output = {
            databaseType, transaction,
            tables: await kysely.introspection.getTables(),
            indexes: await introspectIndexes(tables),
          };
          break;
        case "auth-reference":
          output = await observeAuth();
          break;
        case "mapped-api-key-reference":
          output = await observeMappedApiKey();
          break;
        case "organization-request":
          output = await organizationRequest(request);
          break;
        case "organization-reference-state": {
          const reference = await worker.getD1Database("REFERENCE");
          const { sql, params } = statements[0];
          output = await reference.prepare(sql).bind(...params).all();
          break;
        }
        default:
          throw new Error("Unknown D1 probe operation");
      }
      process.stdout.write(`${JSON.stringify({ output })}\n`);
    } catch (error) {
      process.stdout.write(`${JSON.stringify({ error: String(error.message) })}\n`);
    }
  }
} finally {
  await kysely.destroy();
  await worker.dispose();
}
