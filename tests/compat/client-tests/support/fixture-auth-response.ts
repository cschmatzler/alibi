import { parseCookies } from "better-auth/cookies";
import { expect } from "vitest";
import { z } from "zod";

import { assertExactJsonModelPayload } from "./assurance/exact-json";
import type { ScenarioContext } from "./scenario";

const timestamp = z
  .union([z.string(), z.number()])
  .transform((value) => new Date(value).toISOString());
const nullableText = z.string().nullable();
const userFields = z.object({
  id: z.string(),
  name: z.string(),
  email: z.string(),
  emailVerified: z.boolean(),
  image: nullableText,
  createdAt: timestamp,
  updatedAt: timestamp,
  twoFactorEnabled: z.boolean().nullable().optional(),
});
const adminFields = z.object({
  role: nullableText,
  banned: z.boolean().nullable(),
  banReason: nullableText,
  banExpires: timestamp.nullable(),
});
const emailState = z.object({
  user: adminFields.extend({ id: z.string() }).nullable(),
  sessions: z.array(z.object({ token: z.string() })),
});
const coreSessionFields = z.object({
  id: z.string(),
  userId: z.string(),
  token: z.string(),
  createdAt: timestamp,
  updatedAt: timestamp,
  expiresAt: timestamp,
  ipAddress: nullableText,
  userAgent: nullableText,
});
const sessionFields = coreSessionFields.extend({
  impersonatedBy: nullableText,
  activeOrganizationId: nullableText,
  activeTeamId: nullableText,
});
type Context = Pick<ScenarioContext, "baseURL">;
type Fetch = ReturnType<ScenarioContext["actor"]>["fetch"];
type Shape = "core" | "username" | "two-factor" | "full";
type Model = Parameters<typeof assertExactJsonModelPayload>[2];
type Identity = { email: string; username?: string };

async function fixtureValue(ctx: Context, path: string, query?: Record<string, string>) {
  const url = new URL(path, ctx.baseURL);
  if (query) url.search = new URLSearchParams(query).toString();
  const response = await fetch(url);
  expect(response.status).toBe(200);
  return response.json();
}

function stateByEmail(ctx: Context, email: string) {
  return fixtureValue(ctx, "/__test/admin-role-state", { email }).then((value: unknown) =>
    emailState.parse(value),
  );
}

async function publicUser(
  ctx: Context,
  identity: Identity,
  stored: NonNullable<z.output<typeof emailState>["user"]>,
  shape: Shape,
) {
  const { twoFactorEnabled, ...user } = userFields.parse(
    (await fixtureValue(ctx, "/__test/user-state", { userId: stored.id, includeProfile: "true" }))
      .user,
  );
  expect(user.email).toBe(identity.email);
  const usernames = {
    username: identity.username?.toLowerCase() ?? null,
    displayUsername: identity.username ?? null,
  };
  if (shape === "full") {
    return {
      ...user,
      ...adminFields.parse(stored),
      ...usernames,
      twoFactorEnabled: twoFactorEnabled ?? false,
    };
  }
  if (shape === "username") return { ...user, ...usernames };
  if (shape === "two-factor") return { ...user, twoFactorEnabled: twoFactorEnabled ?? false };
  return user;
}

export async function committedFixtureUserByEmail(ctx: Context, email: string) {
  const { user } = await stateByEmail(ctx, email);
  expect(user, "committed fixture user").not.toBeNull();
  return publicUser(ctx, { email }, user!, "full");
}

export async function committedFixtureUserById(ctx: Context, userId: string) {
  const user = userFields.parse(
    (await fixtureValue(ctx, "/__test/user-state", { userId, includeProfile: "true" })).user,
  );
  const expected = await committedFixtureUserByEmail(ctx, user.email);
  expect(expected.id).toBe(userId);
  return expected;
}

async function committedSessions(ctx: Context) {
  const { snapshot } = await fixtureValue(ctx, "/__test/organization-invitation-stage/state");
  return z.array(sessionFields).parse(snapshot.sessions);
}

export async function committedCoreFixtureSession(
  ctx: Context,
  email: string,
  getCachedValue: (key: string) => Promise<string | null>,
) {
  const { user, sessions } = await stateByEmail(ctx, email);
  expect(user, "committed fixture user").not.toBeNull();
  const id = user!.id;
  const storedUser = await publicUser(ctx, { email }, user!, "core");
  if (sessions.length) {
    expect(sessions, "one database session").toHaveLength(1);
    const rows = (await committedSessions(ctx)).filter((row) => row.userId === id);
    expect(rows.map(({ token }) => token)).toEqual([sessions[0]!.token]);
    return { user: storedUser, session: coreSessionFields.parse(rows[0]) };
  }
  const index = await getCachedValue(`active-sessions-${id}`);
  expect(index, "published session index").not.toBeNull();
  const [{ token, expiresAt }] = z
    .tuple([z.object({ token: z.string(), expiresAt: z.number() })])
    .parse(JSON.parse(index!));
  const cached = await getCachedValue(token);
  expect(cached, "published session row").not.toBeNull();
  const { session } = z.object({ session: coreSessionFields }).parse(JSON.parse(cached!));
  expect(session.token).toBe(token);
  expect(session.userId).toBe(id);
  expect(new Date(session.expiresAt).getTime()).toBe(expiresAt);
  return { user: storedUser, session };
}

export async function committedFixtureUserSessions(ctx: Context, userId: string) {
  return (await committedSessions(ctx))
    .filter((session) => session.userId === userId)
    .map(({ activeTeamId: _, ...session }) => session);
}

function publicSession(row: z.output<typeof sessionFields>, shape: Shape, teams: boolean) {
  const { activeOrganizationId, activeTeamId, impersonatedBy, ...session } = row;
  return {
    ...session,
    ...(shape === "full" && { activeOrganizationId, impersonatedBy }),
    ...(teams && { activeTeamId }),
  };
}

export async function committedFixtureSession(
  ctx: Context,
  email: string,
  token: string,
  shape: Shape,
) {
  const { user } = await stateByEmail(ctx, email);
  expect(user, "committed fixture session user").not.toBeNull();
  const rows = (await committedSessions(ctx)).filter(
    (session) => session.userId === user!.id && session.token === token,
  );
  expect(rows, "committed session for the issued token").toHaveLength(1);
  return {
    session: publicSession(rows[0]!, shape, false),
    user: await publicUser(ctx, { email }, user!, shape),
  };
}

async function signupModel(ctx: Context, identity: Identity, shape: Shape) {
  const state = await stateByEmail(ctx, identity.email);
  expect(state.user, "committed fixture signup user").not.toBeNull();
  expect(state.sessions, "only the signup session is committed").toHaveLength(1);
  return {
    token: state.sessions[0]!.token,
    user: await publicUser(ctx, identity, state.user!, shape),
  };
}

async function assertModel(response: Response, expected: Model) {
  expect(response.status).toBe(200);
  assertExactJsonModelPayload(response, await response.clone().json(), expected);
}

export function exactFixtureSignup(ctx: Context, email: string, shape: Shape) {
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      await assertModel(response, await signupModel(ctx, { email }, shape));
    },
  };
}

async function exactFixtureSignIn(ctx: Context, identity: Identity, shape: Shape) {
  const previous = new Set(
    (await stateByEmail(ctx, identity.email)).sessions.map(({ token }) => token),
  );
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      expect(response.status).toBe(200);
      const state = await stateByEmail(ctx, identity.email);
      expect(state.user, "committed fixture sign-in user").not.toBeNull();
      const issued = state.sessions.filter(({ token }) => !previous.has(token));
      expect(issued, "one newly committed sign-in session").toHaveLength(1);
      await assertModel(response, {
        redirect: false,
        token: issued[0]!.token,
        user: await publicUser(ctx, identity, state.user!, shape),
      });
    },
  };
}

export function exactFixtureEmailSignIn(ctx: Context, email: string, shape: Shape) {
  return exactFixtureSignIn(ctx, { email: email.toLowerCase() }, shape);
}

export function exactFixtureUsernameSignIn(ctx: Context, email: string, username: string) {
  return exactFixtureSignIn(ctx, { email: email.toLowerCase(), username }, "full");
}

async function sessionModel(
  ctx: Context,
  identities: ReadonlyMap<string, Identity>,
  shape: Shape,
  teams: boolean,
  signedCookie?: string,
) {
  if (!identities.size) return;
  const sessions = (await committedSessions(ctx)).filter(
    (session) =>
      identities.has(session.userId) &&
      (!signedCookie || signedCookie.startsWith(`${session.token}.`)),
  );
  if (sessions.length !== 1) return;
  const session = sessions[0]!;
  const identity = identities.get(session.userId)!;
  const { user } = await stateByEmail(ctx, identity.email);
  expect(user?.id).toBe(session.userId);
  return {
    session: publicSession(session, shape, teams),
    user: await publicUser(ctx, identity, user!, shape),
  };
}

export async function exactFixtureSession(ctx: Context, email: string, shape: Shape) {
  const { user } = await stateByEmail(ctx, email);
  expect(user, "committed fixture session user").not.toBeNull();
  const expected = await sessionModel(ctx, new Map([[user!.id, { email }]]), shape, false);
  expect(expected, "a single ordinary fixture session").toBeDefined();
  return {
    hookOptions: { cloneResponse: false },
    onResponse({ response }: { response: Response }) {
      return assertModel(response, expected!);
    },
  };
}

/** Observe only regular fixture signups and selected authorized GET session reads. */
export function fixtureAuthResponseFetch(
  ctx: Context,
  send: Fetch,
  {
    shape,
    sessions = false,
    teams = false,
  }: {
    shape: Shape;
    sessions?: boolean | (() => boolean);
    teams?: boolean;
  },
): Fetch {
  const identities = new Map<string, Identity>();
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input, ctx.baseURL);
    const method = init?.method ?? (input instanceof Request ? input.method : "GET");
    if (method === "POST" && url.pathname.endsWith("/api/auth/sign-up/email")) {
      const body =
        typeof init?.body === "string"
          ? JSON.parse(init.body)
          : input instanceof Request
            ? await input.clone().json()
            : undefined;
      const response = await send(input, init);
      if (response.status !== 200) return response;
      const identity = z.object({ email: z.email(), username: z.string().optional() }).parse(body);
      identity.email = identity.email.toLowerCase();
      const model = await signupModel(ctx, identity, shape);
      await assertModel(response, model);
      identities.set(model.user.id, identity);
      return response;
    }

    const readSession = typeof sessions === "function" ? sessions() : sessions;
    if (!readSession || method !== "GET" || !url.pathname.endsWith("/api/auth/get-session")) {
      return send(input, init);
    }
    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    const cookie = parseCookies(headers.get("cookie") ?? "").get("better-auth.session_token");
    if (init?.credentials === "omit" && !cookie) return send(input, init);
    const expected = await sessionModel(
      ctx,
      identities,
      shape,
      teams,
      cookie && decodeURIComponent(cookie),
    );
    const response = await send(input, init);
    if (expected && response.status === 200) await assertModel(response, expected);
    return response;
  };
}
