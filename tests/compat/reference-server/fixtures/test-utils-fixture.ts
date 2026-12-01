import { memoryAdapter } from "@better-auth/memory-adapter";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { organization, testUtils } from "better-auth/plugins";

import { createDatabase } from "../sqlite.ts";

export async function testUtilsCleanup() {
  const distribution = import.meta.resolve("@better-auth/test-utils/adapter");
  const { cleanupRows } = (await import(new URL("./adapter/cleanup.mjs", distribution).href)) as {
    cleanupRows(
      rows: Record<string, string[]>,
      remove: (model: string, row: string) => Promise<"complete" | "retry">,
    ): Promise<Record<string, string[]>>;
  };
  const tracked = {
    user: ["deleted", "error", "later"],
    "10": ["ten"],
    "4294967295": ["ordinary"],
    organization: ["other"],
    "02": ["zero-padded"],
    "2": ["two"],
    "4294967294": ["largest-index"],
    empty: [],
  };
  const attempts: string[][] = [];
  let failedOnce = false;
  let deferredOnce = false;
  const remove = async (model: string, row: string): Promise<"complete" | "retry"> => {
    attempts.push([model, row]);
    if (row === "error" && !failedOnce) {
      failedOnce = true;
      throw new Error("temporary cleanup error");
    }
    if (row === "later" && !deferredOnce) {
      deferredOnce = true;
      return "retry";
    }
    return "complete";
  };
  const first = await cleanupRows(tracked, remove);
  const second = await cleanupRows(first, remove);
  const third = await cleanupRows(second, remove);
  return Response.json({ first, second, third, attempts });
}

export async function testUtilsFixture(base: BetterAuthOptions) {
  const database = createDatabase();
  const generated: string[] = [];
  let sequence = 0;
  const options = {
    database,
    baseURL: base.baseURL as string,
    secret: base.secret,
    plugins: [organization(), testUtils({ captureOTP: true })],
    advanced: {
      database: {
        generateId({ model }) {
          generated.push(model);
          return `fixture-${model}-${++sequence}`;
        },
      },
      cookies: {
        session_token: { name: "test-utils-token", attributes: { sameSite: "strict" } },
      },
    },
  } satisfies BetterAuthOptions;

  try {
    await (await getMigrations(options)).runMigrations();
    const auth = betterAuth(options);
    const ctx = await auth.$context;
    const helpers = ctx.test;
    const draft = helpers.createUser({ id: "fixture-user", email: "helpers@example.test" });
    const factoryCalls = [...generated];
    const draftPersisted = !!(await ctx.internalAdapter.findUserById(draft.id));
    const user = await helpers.saveUser(draft);
    const login = await helpers.login({ userId: user.id });
    const throughApi = await auth.api.getSession({ headers: login.headers });
    const separate = await helpers.getAuthHeaders({ userId: user.id });
    const individualCookie = (
      await helpers.getCookies({ userId: user.id, domain: "browser.example" })
    )[0]!;
    const org = await helpers.saveOrganization!(
      helpers.createOrganization!({ name: "Fixture Team" }),
    );
    const member = await helpers.addMember!({ organizationId: org.id, userId: user.id });
    const storedMember = member
      ? await ctx.adapter.findOne({ model: "member", where: [{ field: "id", value: member.id }] })
      : null;
    await ctx.internalAdapter.createVerificationValue({
      identifier: `sign-in-otp-${user.email}`,
      value: "123456:0",
      expiresAt: new Date(Date.now() + 60_000),
    });
    const otp = helpers.getOTP!(user.email);
    helpers.clearOTPs!();
    const cleared = helpers.getOTP!(user.email) == null;
    await helpers.deleteOrganization!(org.id);
    const memberDeleted =
      !!member &&
      !(await ctx.adapter.findOne({ model: "member", where: [{ field: "id", value: member.id }] }));
    await helpers.deleteUser(user.id);

    function cookie(input: typeof individualCookie) {
      return {
        name: input.name,
        domain: input.domain,
        path: input.path,
        sameSite: input.sameSite,
        httpOnly: input.httpOnly,
        secure: input.secure,
        hasExpiry: Number.isFinite(input.expires),
      };
    }

    return Response.json({
      factoryCalls,
      defaultIdLengths: await factoryIdLengths(base),
      draftPersisted,
      draft: { id: draft.id, name: draft.name, email: draft.email, verified: draft.emailVerified },
      login: {
        userMatches: login.user.id === user.id,
        ownerMatches: login.session.userId === user.id,
        tokenMatches: login.token === login.session.token,
        cookieMatches:
          login.headers.get("cookie") === `${login.cookies[0]!.name}=${login.cookies[0]!.value}`,
        accepted: throughApi?.user?.id === user.id,
        independent: separate.get("cookie") !== login.headers.get("cookie"),
      },
      cookies: [cookie(login.cookies[0]!), cookie(individualCookie)],
      organization: {
        name: org.name,
        validSlug: /^fixture-team-[a-z0-9]{4}$/.test(org.slug),
        memberRole: member?.role ?? null,
        generatedMemberId:
          !!member?.id.startsWith("fixture-member-") &&
          generated.filter((model) => model === "member").length === 1,
        ownerMatches: member?.userId === user.id && member.organizationId === org.id,
        memberPersisted: !!storedMember,
        memberDeleted,
        deleted: !(await ctx.adapter.findOne({
          model: "organization",
          where: [{ field: "id", value: org.id }],
        })),
      },
      otp,
      cleared,
      userDeleted: !(await ctx.internalAdapter.findUserById(user.id)),
    });
  } finally {
    database.close();
  }
}

async function factoryIdLengths(base: BetterAuthOptions) {
  const values = [];
  const withoutGeneratedId = (): false => false;
  for (const generateId of [undefined, "serial", withoutGeneratedId] as const) {
    const auth = betterAuth({
      baseURL: base.baseURL as string,
      secret: base.secret,
      logger: { disabled: true },
      database: memoryAdapter({}),
      advanced: { database: { generateId } },
      plugins: [organization(), testUtils()],
    });
    const { test } = await auth.$context;
    const user = test.createUser();
    const org = test.createOrganization!();
    let memberLength: number | null = null;
    if (generateId !== "serial") {
      await test.saveUser(user);
      await test.saveOrganization!(org);
      const member = await test.addMember!({ organizationId: org.id, userId: user.id });
      memberLength = member?.id.length ?? null;
    }
    values.push([user.id.length, org.id.length, memberLength]);
  }
  return values;
}

export async function testUtilsDefaults(base: BetterAuthOptions) {
  const options = {
    baseURL: "https://[::1]:9443",
    secret: base.secret,
    logger: { disabled: true },
    advanced: {
      cookies: {
        session_token: {
          attributes: { sameSite: "none", httpOnly: false, path: "", maxAge: Number.NaN },
        },
      },
    },
  } satisfies BetterAuthOptions;
  const configured = betterAuth({
    ...options,
    database: memoryAdapter({}),
    plugins: [organization(), testUtils({ captureOTP: true })],
  });
  const plain = betterAuth({ ...options, database: memoryAdapter({}), plugins: [testUtils()] });
  const [ctx, plainContext] = await Promise.all([configured.$context, plain.$context]);
  const org = ctx.test.createOrganization!({ name: "" });
  const user = await ctx.test.saveUser(ctx.test.createUser());
  const [cookie] = await ctx.test.getCookies({ userId: user.id, domain: "" });
  for (const [prefix, identifier, value] of [
    ["email-verification-otp-", "email", "123456:0"],
    ["sign-in-otp-", "sign-in", "234567:3"],
    ["forget-password-otp-", "password", "345678"],
    ["phone-verification-otp-", "phone", "456789:1"],
    ["", "other", "567890"],
    ["sign-in-otp-", "empty", ":0"],
  ] as const) {
    await ctx.internalAdapter.createVerificationValue({
      identifier: prefix + identifier,
      value,
      expiresAt: new Date(Date.now() + 60_000),
    });
  }
  return Response.json({
    hasOrganizationHelpers: typeof plainContext.test.createOrganization === "function",
    capturesByDefault: typeof plainContext.test.getOTP === "function",
    organization: { name: org.name, defaultSlug: /^test-organization-[a-z0-9]{4}$/.test(org.slug) },
    cookie: {
      name: cookie!.name,
      domain: cookie!.domain,
      path: cookie!.path,
      sameSite: cookie!.sameSite,
      httpOnly: cookie!.httpOnly,
      secure: cookie!.secure,
      hasExpiry: cookie!.expires !== undefined,
    },
    otp: ["email", "sign-in", "password", "phone", "other", "empty"].map(
      (key) => ctx.test.getOTP!(key) ?? null,
    ),
  });
}
