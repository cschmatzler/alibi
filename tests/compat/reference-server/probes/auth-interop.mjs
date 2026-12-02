import { readFileSync } from "node:fs";

const password = "sqlite-interop-fixture-password";
const baseURL = "http://localhost:3000";

export const authOptions = {
  baseURL,
  secret: "sqlite-interop-fixture-secret-at-least-32-characters",
  emailAndPassword: { enabled: true },
  rateLimit: { enabled: false },
};

export function inspectSqliteDatabase(db, createdColumn) {
  return {
    sessions: db.prepare('SELECT count(*) AS total FROM "session"').get().total,
    dateKinds: db
      .prepare(
        'SELECT DISTINCT typeof("' + createdColumn.replaceAll('"', '""') + '") AS kind FROM "user"',
      )
      .all(),
  };
}

export async function runAuthProbe(auth, operation, inspect) {
  const { adapter } = await auth.$context;

  async function call(path, body, cookie) {
    const response = await auth.handler(
      new Request(new URL(`/api/auth/${path}`, baseURL), {
        method: body === undefined ? "GET" : "POST",
        headers: {
          origin: baseURL,
          "content-type": "application/json",
          ...(cookie ? { cookie } : {}),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      }),
    );
    const data = await response.json();
    if (response.status !== 200 || !data) {
      throw new Error(`${path}: expected a successful response, received ${response.status}`);
    }
    return {
      data,
      cookie: response.headers
        .getSetCookie()
        .map((entry) => entry.split(";")[0])
        .join("; "),
    };
  }

  if (operation === "seed") {
    const { data, cookie } = await call("sign-up/email", {
      name: "Reference owner",
      email: "reference-owner@example.test",
      password,
    });
    const expiresAt = new Date("2035-01-02T03:04:05.678Z");
    const verification = await adapter.create({
      model: "verification",
      data: { identifier: "reference-proof", value: "reference-value", expiresAt },
    });
    return {
      id: data.user.id,
      createdAt: data.user.createdAt,
      cookie,
      verificationExpiresAt: verification.expiresAt,
    };
  } else if (operation === "verify") {
    const input = JSON.parse(readFileSync(0, "utf8"));
    const { data: session } = await call("get-session", undefined, input.cookie);
    const { data: signIn } = await call("sign-in/email", {
      email: "rust-owner@example.test",
      password,
    });
    const account = await adapter.findOne({
      model: "account",
      where: [{ field: "id", value: input.accountId }],
    });
    const verification = await adapter.findOne({
      model: "verification",
      where: [{ field: "identifier", value: "rust-proof" }],
    });
    return {
      referenceOwner: { id: session.user.id, name: session.user.name },
      rustOwner: { id: signIn.user.id, name: signIn.user.name },
      ...(await inspect()),
      verificationExpiresAt: verification.expiresAt,
      accessTokenExpiresAt: account.accessTokenExpiresAt,
    };
  } else {
    throw new Error(`Unknown fixture operation: ${operation}`);
  }
}
