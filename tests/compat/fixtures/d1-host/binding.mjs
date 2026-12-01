import { createInterface } from "node:readline";
import { createKyselyAdapter } from "@better-auth/kysely-adapter";
import { betterAuth } from "better-auth";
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
async function observeAuth() {
  const reference = await worker.getD1Database("REFERENCE");
  const baseURL = "http://fixture.example.test";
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
try {
  for await (const line of lines) {
    try {
      const { operation, statements, tables } = JSON.parse(line);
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
