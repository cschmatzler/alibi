import { build } from "esbuild";
import { chromium, type Page } from "playwright";
import { Cookie } from "tough-cookie";
import { expect } from "vitest";
import { z } from "zod";

import {
  assertExactJsonModelPayload,
  exactJsonResponseOptions,
} from "../../../support/assurance/exact-json";
import { withMultiSessionCookieOccurrence } from "../../../support/assurance/wire";
import { Authenticator } from "../../../support/authenticator";
import {
  committedFixtureSession,
  committedFixtureUserByEmail,
  committedFixtureUserSessions,
  exactFixtureSignup,
  exactFixtureUsernameSignIn,
  fixtureAuthResponseFetch,
} from "../../../support/fixture-auth-response";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";
import { generateCurrentTotp, redactTwoFactorPayload } from "../../../support/totp";
import { organizationResponseFetch } from "../../plugins/organization/response-models";
import type { FetchInput } from "./browser-client";

const bundle = await build({
  entryPoints: [new URL("./browser-client.ts", import.meta.url).pathname],
  platform: "browser",
  bundle: true,
  write: false,
  format: "iife",
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
});
const script = bundle.outputFiles[0]!.text;
type ProbeOptions = {
  organizations?: boolean;
  jsonContentType?: boolean;
  passkeys?: boolean;
  exactOrganizationResponses?: boolean;
  fixtureAuth?: Parameters<typeof fixtureAuthResponseFetch>[2];
};
async function openProbe(
  ctx: ScenarioContext,
  actor: ReturnType<ScenarioContext["actor"]>,
  options: ProbeOptions = {},
) {
  const browser = await chromium.launch({
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
  });
  const methods: string[] = [];
  let previousDispatch = Promise.resolve();
  let releaseDispatch: (() => void) | undefined;
  const dispatch: typeof actor.fetch = (...args) => {
    const response = actor.fetch(...args);
    releaseDispatch?.();
    return response;
  };
  const organizationFetch = options.exactOrganizationResponses
    ? organizationResponseFetch(ctx, dispatch, { teams: false })
    : actor.fetch;
  const modeledFetch = options.fixtureAuth
    ? fixtureAuthResponseFetch(ctx, organizationFetch, options.fixtureAuth)
    : organizationFetch;
  const fetch: typeof actor.fetch = options.exactOrganizationResponses
    ? async (input, init) => {
        const previous = previousDispatch;
        const dispatched = Promise.withResolvers<void>();
        previousDispatch = dispatched.promise;
        await previous;
        // Keep both models' pre-reads in bridge order up to the real dispatch.
        releaseDispatch = dispatched.resolve;
        try {
          return await modeledFetch(input, init);
        } finally {
          dispatched.resolve();
        }
      }
    : modeledFetch;
  try {
    const page = await browser.newPage();
    await page.exposeFunction("reactFetch", async (input: FetchInput) => {
      if (new URL(input.url).pathname.endsWith("/get-session")) methods.push(input.method);
      const response = await fetch(input.url, {
        method: input.method,
        headers: input.headers,
        ...(input.body === undefined ? {} : { body: input.body }),
      });
      return {
        status: response.status,
        headers: [...response.headers],
        body: await response.text(),
      };
    });
    const query = new URLSearchParams({ organizations: String(options.organizations ?? true) });
    if (options.jsonContentType) query.set("jsonContentType", "true");
    if (options.passkeys) query.set("passkeys", "true");
    await page.goto(`${ctx.baseURL}/__health?${query}`);
    await page.addScriptTag({ content: script });
    return { browser, page, methods };
  } catch (error) {
    await browser.close();
    throw error;
  }
}

async function settledSession(
  page: Page,
  expected: {
    userId: string | null;
    token?: string;
    role?: string;
    twoFactorEnabled?: boolean;
    readsAfter?: number;
    activeOrganizationId?: string | null;
  },
) {
  await page
    .waitForFunction(
      ({ userId, token, role, twoFactorEnabled, readsAfter, activeOrganizationId }) => {
        const node = document.querySelector("#session");
        if (!node) return false;
        const state = JSON.parse(node.textContent!);
        return (
          !state.isPending &&
          !state.isRefetching &&
          state.error === null &&
          (state.data?.user.id ?? null) === userId &&
          (token === undefined || state.data?.session.token === token) &&
          (role === undefined || state.data?.user.role === role) &&
          (twoFactorEnabled === undefined ||
            state.data?.user.twoFactorEnabled === twoFactorEnabled) &&
          (activeOrganizationId === undefined ||
            state.data?.session.activeOrganizationId === activeOrganizationId) &&
          (readsAfter === undefined || window.reactSessionReads > readsAfter)
        );
      },
      expected,
    )
    .catch(async (error: unknown) => {
      throw new Error(
        `Expected mounted session ${JSON.stringify(expected)}; observed ${await page.locator("#session").textContent()}`,
        { cause: error },
      );
    });
  return JSON.parse((await page.locator("#session").textContent())!);
}

async function settledOrganizationMount(page: Page) {
  await page.waitForFunction(() => {
    const node = document.querySelector("#organizations");
    if (!node) return false;
    const state = JSON.parse(node.textContent!) as Record<
      string,
      { isPending: boolean; isRefetching: boolean }
    >;
    return Object.values(state).every(({ isPending, isRefetching }) => !isPending && !isRefetching);
  });
}

compatScenario(
  "Official React hooks observe auth and organization lifecycle mutations",
  async (ctx) => {
    const actor = ctx.actor("react");
    let anonymous = true;
    let usernameSignIn: Awaited<ReturnType<typeof exactFixtureUsernameSignIn>> | undefined;
    const literalResponses = {
      "/api/auth/update-user": exactJsonResponseOptions(200, { status: true }),
      "/api/auth/revoke-session": exactJsonResponseOptions(200, { status: true }),
      "/api/auth/sign-out": exactJsonResponseOptions(200, { success: true }),
    };
    const guestSession = exactJsonResponseOptions(200, null);
    const invalidPassword = exactJsonResponseOptions(401, {
      code: "INVALID_USERNAME_OR_PASSWORD",
      message: "Invalid username or password",
    });
    const unauthorized = exactJsonResponseOptions(401, {
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });
    const noActiveOrganization = exactJsonResponseOptions(400, {
      code: "NO_ACTIVE_ORGANIZATION",
      message: "No active organization",
    });
    const modeledActor: typeof actor = {
      ...actor,
      async fetch(input, init) {
        const path = new URL(input instanceof Request ? input.url : input, ctx.baseURL).pathname;
        const sessionExpected =
          path === "/api/auth/get-session" && anonymous ? guestSession : undefined;
        const signinExpected =
          path === "/api/auth/sign-in/username" ? (usernameSignIn ?? invalidPassword) : undefined;
        const response = await actor.fetch(input, init);
        const readOrganization =
          /^\/api\/auth\/organization\/(get-active-member(?:-role)?|get-full-organization)$/.test(
            path,
          );
        const organizationError =
          readOrganization && response.status === 401
            ? unauthorized
            : readOrganization && response.status === 400
              ? noActiveOrganization
              : undefined;
        const expected =
          sessionExpected ??
          signinExpected ??
          literalResponses[path as keyof typeof literalResponses] ??
          organizationError;
        if (expected) await expected.onResponse({ response });
        return response;
      },
    };
    const { browser, page } = await openProbe(ctx, modeledActor, {
      exactOrganizationResponses: true,
      fixtureAuth: { shape: "full", sessions: true },
    });
    try {
      const session = async () => JSON.parse((await page.locator("#session").textContent())!);
      const organizations = async () =>
        JSON.parse((await page.locator("#organizations").textContent())!);
      await page.waitForFunction(() => {
        const node = document.querySelector("#session");
        if (!node) return false;
        const state = JSON.parse(node.textContent!);
        return !state.isPending && !state.isRefetching;
      });
      expect(await session()).toEqual({
        data: null,
        error: null,
        isPending: false,
        isRefetching: false,
      });
      const email = ctx.uniqueEmail("react");
      const username = `react${ctx
        .uniqueToken("owner")
        .replace(/[^a-z0-9]/gi, "")
        .slice(-20)}`;
      anonymous = false;
      const created = await page.evaluate(
        async ({ email, username }) =>
          window.reactClient.signUp.email({
            email,
            username,
            name: "React Owner",
            password: "password123",
          }),
        { email, username },
      );
      expect(created.error).toBeNull();
      expect(created.data?.user.email).toBe(email);
      const userId = created.data!.user.id;
      await settledSession(page, { userId });
      // The session render mounts the organization hooks, whose reads settle separately.
      await settledOrganizationMount(page);
      const renamed = await page.evaluate(() =>
        window.reactClient.updateUser({ name: "Renamed Owner" }),
      );
      expect(renamed.error).toBeNull();
      await page.waitForFunction(
        () =>
          JSON.parse(document.querySelector("#session")!.textContent!).data?.user.name ===
          "Renamed Owner",
      );
      const afterUpdate = await session();
      expect(afterUpdate.error).toBeNull();
      const readsBeforeCreate = await page.evaluate(() => window.reactSessionReads);
      const organization = await page.evaluate(
        async (slug) =>
          window.reactClient.organization.create({ name: "React Organization", slug }),
        ctx.uniqueToken("react-org"),
      );
      expect(organization.error).toBeNull();
      const organizationId = organization.data!.id;
      await page.waitForFunction((id) => {
        const node = document.querySelector("#organizations");
        if (!node) return false;
        const state = JSON.parse(node.textContent!);
        return (
          state.active.data?.id === id &&
          state.list.data?.some((org: { id: string }) => org.id === id) &&
          state.member.data?.organizationId === id &&
          state.role.data?.role === "owner" &&
          Object.values(state).every((entry: any) => !entry.isPending && !entry.isRefetching)
        );
      }, organizationId);
      await settledSession(page, {
        userId,
        activeOrganizationId: organizationId,
        readsAfter: readsBeforeCreate,
      });
      const afterCreate = await organizations();
      const roleRefreshes = [];
      for (const [query, role] of [
        [{ organizationId: "" }, "owner,admin"],
        [{ organizationSlug: "" }, "owner,member"],
        [{ userId: "" }, "owner"],
      ] as const) {
        // A suppressed signal models a mutation the mounted hooks have not seen.
        // The subsequent React endpoint call must succeed before its real
        // organization listener can refresh all three mounted subscriptions.
        const previous = await organizations();
        const changed = await page.evaluate(
          ({ memberId, organizationId, role }) =>
            window.reactClient.organization.updateMemberRole({
              memberId,
              organizationId,
              role,
              fetchOptions: { disableSignal: true },
            }),
          { memberId: afterCreate.member.data.id, organizationId, role },
        );
        expect(changed.error).toBeNull();
        expect(changed.data?.role).toBe(role);
        expect(await organizations()).toEqual(previous);
        const read = await page.evaluate(
          (query) => window.reactClient.organization.getActiveMemberRole({ query }),
          query,
        );
        expect(read.error, JSON.stringify(query)).toBeNull();
        expect(read.data).toEqual({ role });
        await page.waitForFunction(
          ({ userId, role }) => {
            const state = JSON.parse(document.querySelector("#organizations")!.textContent!);
            return (
              state.member.data?.role === role &&
              state.role.data?.role === role &&
              state.active.data?.members.some(
                (member: { userId: string; role: string }) =>
                  member.userId === userId && member.role === role,
              ) &&
              Object.values(state).every(
                (entry: any) => !entry.isPending && !entry.isRefetching && entry.error === null,
              )
            );
          },
          { userId, role },
        );
        roleRefreshes.push({
          selector: Object.keys(query)[0],
          changed,
          read,
          rendered: await organizations(),
        });
      }
      const renamedOrganization = await page.evaluate(
        (organizationId) =>
          window.reactClient.organization.update({
            organizationId,
            data: { name: "Renamed Organization" },
          }),
        organizationId,
      );
      expect(renamedOrganization.error).toBeNull();
      await page.waitForFunction(() => {
        const state = JSON.parse(document.querySelector("#organizations")!.textContent!);
        return (
          state.active.data?.name === "Renamed Organization" &&
          state.list.data?.[0]?.name === "Renamed Organization" &&
          Object.values(state).every((entry: any) => !entry.isRefetching)
        );
      });
      const afterOrganizationUpdate = await organizations();
      const readsBeforeDelete = await page.evaluate(() => window.reactSessionReads);
      const deleted = await page.evaluate(
        (organizationId) => window.reactClient.organization.delete({ organizationId }),
        organizationId,
      );
      expect(deleted.error).toBeNull();
      await page.waitForFunction(() => {
        const state = JSON.parse(document.querySelector("#organizations")!.textContent!);
        return (
          state.list.data?.length === 0 &&
          state.active.data === null &&
          Object.values(state).every((entry: any) => !entry.isRefetching)
        );
      });
      const afterDelete = await organizations();
      // The organization hooks can settle before the delete-triggered session read.
      await settledSession(page, {
        userId,
        activeOrganizationId: null,
        readsAfter: readsBeforeDelete,
      });
      anonymous = true;
      const signedOut = await page.evaluate(() => window.reactClient.signOut());
      expect(signedOut.error).toBeNull();
      await page.waitForFunction(
        () => JSON.parse(document.querySelector("#session")!.textContent!).data === null,
      );
      const wrongPassword = await page.evaluate(
        (username) =>
          window.reactClient.signIn.username({ username, password: "incorrect-password" }),
        username,
      );
      expect(wrongPassword.error?.status).toBe(401);
      expect((await session()).data).toBeNull();
      usernameSignIn = await exactFixtureUsernameSignIn(ctx, email, username);
      anonymous = false;
      const signedIn = await page.evaluate(
        (username) => window.reactClient.signIn.username({ username, password: "password123" }),
        username,
      );
      expect(signedIn.error).toBeNull();
      const afterSignIn = await settledSession(page, { userId });
      await settledOrganizationMount(page);
      expect(afterSignIn.data.user.name).toBe("Renamed Owner");
      anonymous = true;
      const revoked = await page.evaluate(
        (token) => window.reactClient.revokeSession({ token }),
        afterSignIn.data.session.token,
      );
      expect(revoked.error).toBeNull();
      await page.waitForFunction(
        () => JSON.parse(document.querySelector("#session")!.textContent!).data === null,
      );
      return ctx.snapshot({
        created,
        afterUpdate,
        organization,
        afterCreate,
        roleRefreshes,
        renamedOrganization,
        afterOrganizationUpdate,
        deleted,
        afterDelete,
        signedOut,
        wrongPassword,
        signedIn,
        afterSignIn,
        revoked,
        final: await session(),
      });
    } finally {
      await browser.close();
    }
  },
  [],
  60_000,
  { reactOrganizationSessionClock: true },
);

compatScenario(
  "React deferred refresh accepts the SDK refresh POST and renews the session",
  async (ctx) => {
    const observations = [];
    for (const [profile, jsonContentType] of [
      ["session-deferred", false],
      ["session-deferred", true],
      ["session-deferred-no-refresh", false],
    ] as const) {
      const actor = ctx.actor(`${profile}-${jsonContentType}`, profile);
      const email = ctx.uniqueEmail(`${profile}-${jsonContentType}`);
      const issued = await actor.client.signUp.email({
        email,
        name: "React Refresh Owner",
        password: "password123",
        fetchOptions: exactFixtureSignup(ctx, email, "full"),
      });
      expect(issued.error).toBeNull();
      const expiry = new Date(Date.now() + 3_600_000).toISOString();
      const aged = await actor.fetch(`${ctx.baseURL}/__test/expire-session`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: issued.data!.token, expiresAt: expiry }),
      });
      expect(aged.status).toBe(200);
      expect(await aged.json()).toEqual({ updated: 1 });
      const readCommitted = () => committedFixtureSession(ctx, email, issued.data!.token!, "full");
      const before = await readCommitted();
      const modeledActor: typeof actor = {
        ...actor,
        async fetch(input, init) {
          const response = await actor.fetch(input, init);
          const url = new URL(input instanceof Request ? input.url : input, ctx.baseURL);
          if (url.pathname.endsWith("/get-session")) {
            const expected =
              init?.method === "POST"
                ? await readCommitted()
                : { ...before, needsRefresh: profile === "session-deferred" };
            expect(response.status).toBe(200);
            assertExactJsonModelPayload(response, await response.clone().json(), expected);
          }
          return response;
        },
      };
      const { browser, page, methods } = await openProbe(ctx, modeledActor, {
        organizations: false,
        jsonContentType,
      });
      try {
        await page.waitForFunction(() => {
          const node = document.querySelector("#session");
          if (!node) return false;
          const state = JSON.parse(node.textContent!);
          return !state.isPending && !state.isRefetching;
        });
        const session = JSON.parse((await page.locator("#session").textContent())!);
        const persisted = (await ctx.readUserState({ userId: issued.data!.user.id })) as any;
        expect(persisted.sessions).toHaveLength(1);
        expect(session.error).toBeNull();
        expect(session.data.session.userId).toBe(issued.data!.user.id);
        expect(persisted.sessions[0].expiresAt).toBe(session.data.session.expiresAt);
        if (profile === "session-deferred") {
          expect(methods).toEqual(["GET", "POST"]);
          expect(Date.parse(session.data.session.expiresAt)).toBeGreaterThan(
            Date.parse(expiry) + 6 * 86_400_000,
          );
        } else {
          expect(methods).toEqual(["GET"]);
          expect(session.data.session.expiresAt).toBe(expiry);
        }
        observations.push({
          profile,
          jsonContentType,
          issued,
          session,
          methods,
          persisted,
        });
      } finally {
        await browser.close();
      }
    }
    return ctx.snapshot(observations);
  },
);

compatScenario(
  "React multi-session actions switch mounted identity and explicitly recover revoked fallback",
  async (ctx) => {
    const actor = ctx.actor("react-multi", "multi-session");
    const aliceEmail = ctx.uniqueEmail("react-alice");
    const bobEmail = ctx.uniqueEmail("react-bob");
    const signupSteps = new Map([
      [aliceEmail, "alice-signup"],
      [bobEmail, "bob-signup"],
    ]);
    let revokedToken: string | undefined;
    const cookieObservations = new Map<
      string,
      { count: number; httpOnly: boolean; retired: boolean }
    >();
    function expectDeviceCookie(step: string, retired = false) {
      const observed = cookieObservations.get(step);
      expect(observed?.count, "one cookie for the affected device session").toBe(1);
      expect(observed?.httpOnly, "device cookie is HttpOnly").toBe(true);
      expect(observed?.retired, "device cookie retirement matches the request").toBe(retired);
    }
    let anonymous = true;
    let ordinaryReads = true;
    let activeResponse: Awaited<ReturnType<typeof committedFixtureSession>> | undefined;
    let deviceResponse: Awaited<ReturnType<typeof committedFixtureSession>>[] | undefined;
    const guestSession = exactJsonResponseOptions(200, null);
    const rejectedSelection = exactJsonResponseOptions(401, {
      code: "INVALID_SESSION_TOKEN",
      message: "Invalid session token",
    });
    const modeledActor: typeof actor = {
      ...actor,
      async fetch(input, init) {
        const url = new URL(input instanceof Request ? input.url : input, ctx.baseURL);
        const path = /\/multi-session\/([^/]+)$/.exec(url.pathname)?.[1];
        const literal =
          path === "set-active" && !activeResponse
            ? rejectedSelection
            : anonymous && url.pathname.endsWith("/api/auth/get-session")
              ? guestSession
              : undefined;
        const expected =
          path === "list-device-sessions"
            ? deviceResponse
            : path === "set-active"
              ? activeResponse
              : path === "revoke"
                ? { status: true }
                : undefined;
        const signup = init?.method === "POST" && url.pathname.endsWith("/api/auth/sign-up/email");
        const cookieStep = signup
          ? signupSteps.get(
              z.object({ email: z.string() }).parse(JSON.parse(z.string().parse(init.body))).email,
            )
          : path === "revoke"
            ? "alice-revoke"
            : undefined;
        const send = () => actor.fetch(input, init);
        if (cookieStep && url.pathname.startsWith("/api/auth/")) {
          url.pathname = `${authProfilePath("multi-session")}${url.pathname.slice("/api/auth".length)}`;
        }
        const response = cookieStep
          ? await withMultiSessionCookieOccurrence(url, cookieStep, send)
          : await send();
        if (cookieStep) {
          const token = signup
            ? z.object({ token: z.string() }).parse(await response.clone().json()).token
            : z.string().parse(revokedToken);
          const name = `better-auth.session_token_multi-${token.toLowerCase()}`;
          const cookies = response.headers.getSetCookie().map((raw) => Cookie.parse(raw));
          const matches = cookies.filter((cookie) => cookie?.key === name);
          cookieObservations.set(cookieStep, {
            count: matches.length,
            httpOnly: matches[0]?.httpOnly === true,
            retired: matches[0]?.maxAge === 0,
          });
        }
        if (literal) await literal.onResponse({ response });
        if (expected) {
          expect(response.status).toBe(200);
          assertExactJsonModelPayload(response, await response.clone().json(), expected);
        }
        return response;
      },
    };
    const { browser, page } = await openProbe(ctx, modeledActor, {
      organizations: false,
      fixtureAuth: { shape: "core", sessions: () => ordinaryReads },
    });
    try {
      await settledSession(page, { userId: null });
      anonymous = false;
      const alice = await page.evaluate(
        (email) =>
          window.reactClient.signUp.email({ email, name: "React Alice", password: "password123" }),
        aliceEmail,
      );
      expect(alice.error).toBeNull();
      expectDeviceCookie("alice-signup");
      await settledSession(page, { userId: alice.data!.user.id, token: alice.data!.token! });
      const bob = await page.evaluate(
        (email) =>
          window.reactClient.signUp.email({ email, name: "React Bob", password: "password123" }),
        bobEmail,
      );
      expect(bob.error).toBeNull();
      expectDeviceCookie("bob-signup");
      const before = await settledSession(page, {
        userId: bob.data!.user.id,
        token: bob.data!.token!,
      });
      ordinaryReads = false;
      const aliceBefore = await ctx.readUserState({ userId: alice.data!.user.id });
      const bobBefore = await ctx.readUserState({ userId: bob.data!.user.id });
      expect(aliceBefore).toMatchObject({ sessions: [{ token: alice.data!.token }] });
      expect(bobBefore).toMatchObject({ sessions: [{ token: bob.data!.token }] });
      // The fixture's equal-path device cookies arrive in signup order.
      deviceResponse = await Promise.all(
        [alice.data!, bob.data!].map(({ user, token }) =>
          committedFixtureSession(ctx, user.email, token!, "core"),
        ),
      );
      const listed = await page.evaluate(() =>
        window.reactClient.multiSession.listDeviceSessions(),
      );
      expect(listed.error).toBeNull();
      expect(new Set(listed.data!.map((row) => row.user.id))).toEqual(
        new Set([alice.data!.user.id, bob.data!.user.id]),
      );
      const rejected = await page.evaluate(() =>
        window.reactClient.multiSession.setActive({ sessionToken: "unproved-session-token" }),
      );
      expect(rejected.error?.code).toBe("INVALID_SESSION_TOKEN");
      expect(await settledSession(page, { userId: bob.data!.user.id })).toEqual(before);
      activeResponse = await committedFixtureSession(
        ctx,
        alice.data!.user.email,
        alice.data!.token!,
        "core",
      );
      const selected = await page.evaluate(
        (sessionToken) => window.reactClient.multiSession.setActive({ sessionToken }),
        alice.data!.token!,
      );
      activeResponse = undefined;
      expect(selected.error).toBeNull();
      const switched = await settledSession(page, {
        userId: alice.data!.user.id,
        token: alice.data!.token!,
      });
      expect(await ctx.readUserState({ userId: alice.data!.user.id })).toEqual(aliceBefore);
      expect(await ctx.readUserState({ userId: bob.data!.user.id })).toEqual(bobBefore);
      revokedToken = alice.data!.token!;
      const revoked = await page.evaluate(
        (sessionToken) => window.reactClient.multiSession.revoke({ sessionToken }),
        revokedToken,
      );
      expect(revoked.error).toBeNull();
      expectDeviceCookie("alice-revoke", true);
      const stale = JSON.parse((await page.locator("#session").textContent())!);
      expect(stale).toEqual(switched);
      await page.locator("#refetch").click();
      const fallback = await settledSession(page, {
        userId: bob.data!.user.id,
        token: bob.data!.token!,
      });
      const replay = await page.evaluate(
        (sessionToken) => window.reactClient.multiSession.setActive({ sessionToken }),
        alice.data!.token!,
      );
      expect(replay.error?.code).toBe("INVALID_SESSION_TOKEN");
      expect(await settledSession(page, { userId: bob.data!.user.id })).toEqual(fallback);
      const aliceState = await ctx.readUserState({ userId: alice.data!.user.id });
      expect(aliceState).toMatchObject({ sessions: [] });
      const bobState = await ctx.readUserState({ userId: bob.data!.user.id });
      expect(bobState).toEqual(bobBefore);
      return ctx.snapshot({
        alice,
        bob,
        aliceBefore,
        bobBefore,
        listed,
        before,
        rejected,
        selected,
        switched,
        revoked,
        stale,
        fallback,
        replay,
        aliceState,
        bobState,
      });
    } finally {
      await browser.close();
    }
  },
  [],
  60_000,
);

compatScenario(
  "React admin impersonation publishes target identity and restores the original mounted session",
  async (ctx) => {
    const actor = ctx.actor("react-admin");
    const targetEmail = ctx.uniqueEmail("react-target");
    const target = await ctx.actor("react-target").client.signUp.email({
      email: targetEmail,
      name: "React Target",
      password: "password123",
    });
    expect(target.error).toBeNull();
    const targetId = target.data!.user.id;
    let previousTargetTokens: Set<string> | undefined;
    let originalResponse: Awaited<ReturnType<typeof committedFixtureSession>> | undefined;
    const modeledActor: typeof actor = {
      ...actor,
      async fetch(input, init) {
        const path = new URL(input instanceof Request ? input.url : input, ctx.baseURL).pathname;
        const response = await actor.fetch(input, init);
        if (path.endsWith("/admin/impersonate-user") && previousTargetTokens) {
          expect(response.status).toBe(200);
          const previous = previousTargetTokens;
          const issued = (await committedFixtureUserSessions(ctx, targetId)).filter(
            ({ token }) => !previous.has(token),
          );
          expect(issued, "the newly committed impersonation session").toHaveLength(1);
          assertExactJsonModelPayload(response, await response.clone().json(), {
            session: issued[0]!,
            user: await committedFixtureUserByEmail(ctx, targetEmail),
          });
        } else if (path.endsWith("/admin/stop-impersonating")) {
          expect(response.status).toBe(200);
          expect(originalResponse, "the committed session before impersonating").toBeDefined();
          assertExactJsonModelPayload(response, await response.clone().json(), originalResponse!);
        }
        return response;
      },
    };
    const { browser, page } = await openProbe(ctx, modeledActor, { organizations: false });
    try {
      await settledSession(page, { userId: null });
      const denied = await page.evaluate(
        (userId) => window.reactClient.admin.impersonateUser({ userId }),
        target.data!.user.id,
      );
      expect(denied.error?.status).toBe(401);
      await settledSession(page, { userId: null });
      const email = ctx.uniqueEmail("react-admin");
      const owner = await page.evaluate(
        (email) =>
          window.reactClient.signUp.email({ email, name: "React Admin", password: "password123" }),
        email,
      );
      expect(owner.error).toBeNull();
      await settledSession(page, { userId: owner.data!.user.id });
      await ctx.promoteAdmin({ email });
      await page.locator("#refetch").click();
      const original = await settledSession(page, {
        userId: owner.data!.user.id,
        token: owner.data!.token!,
        role: "admin",
      });
      const targetBefore = await ctx.readUserState({ userId: target.data!.user.id });
      previousTargetTokens = new Set(
        (await committedFixtureUserSessions(ctx, targetId)).map(({ token }) => token),
      );
      originalResponse = await committedFixtureSession(ctx, email, owner.data!.token!, "full");
      const impersonated = await page.evaluate(
        (userId) => window.reactClient.admin.impersonateUser({ userId }),
        target.data!.user.id,
      );
      expect(impersonated.error).toBeNull();
      const during = await settledSession(page, {
        userId: target.data!.user.id,
        token: impersonated.data!.session.token,
      });
      expect(during.data.session.impersonatedBy).toBe(owner.data!.user.id);
      const stopped = await page.evaluate(() => window.reactClient.admin.stopImpersonating());
      expect(stopped.error).toBeNull();
      const restored = await settledSession(page, {
        userId: owner.data!.user.id,
        token: owner.data!.token!,
        role: "admin",
      });
      expect(restored).toEqual(original);
      expect(await ctx.readUserState({ userId: target.data!.user.id })).toEqual(targetBefore);
      return ctx.snapshot({
        target,
        denied,
        owner,
        original,
        targetBefore,
        impersonated,
        during,
        stopped,
        restored,
      });
    } finally {
      await browser.close();
    }
  },
  [],
  60_000,
);

compatScenario(
  "React two-factor actions invalidate mounted security state and deliver the real redirect callback",
  async (ctx) => {
    const actor = ctx.actor("react-two-factor");
    const email = ctx.uniqueEmail("react-two-factor");
    const modeledActor: typeof actor = {
      ...actor,
      async fetch(input, init) {
        const path = new URL(input instanceof Request ? input.url : input, ctx.baseURL).pathname;
        if (path === "/api/auth/two-factor/verify-totp") {
          const user = await committedFixtureUserByEmail(ctx, email);
          const before = await committedFixtureUserSessions(ctx, user.id);
          const enrollment = !z.object({ twoFactorEnabled: z.boolean() }).parse(user)
            .twoFactorEnabled;
          expect(before).toHaveLength(enrollment ? 1 : 0);
          const response = await actor.fetch(input, init);
          // Enrollment returns the pre-request token and user while rotating
          // the browser cookie. A sign-in proof returns the newly stored token.
          const issued = enrollment ? before : await committedFixtureUserSessions(ctx, user.id);
          expect(issued).toHaveLength(1);
          await exactJsonResponseOptions(200, {
            token: issued[0]!.token,
            user,
          }).onResponse({ response });
          return response;
        }
        const response = await actor.fetch(input, init);
        if (path === "/api/auth/sign-in/email") {
          await exactJsonResponseOptions(200, {
            twoFactorRedirect: true,
            twoFactorMethods: ["totp", "otp"],
          }).onResponse({ response });
        } else if (path === "/api/auth/two-factor/disable") {
          await exactJsonResponseOptions(200, { status: true }).onResponse({ response });
        }
        return response;
      },
    };
    const { browser, page } = await openProbe(ctx, modeledActor, { organizations: false });
    try {
      await settledSession(page, { userId: null });
      const owner = await page.evaluate(
        (email) =>
          window.reactClient.signUp.email({
            email,
            name: "React Two Factor",
            password: "password123",
          }),
        email,
      );
      expect(owner.error).toBeNull();
      const initial = await settledSession(page, {
        userId: owner.data!.user.id,
        twoFactorEnabled: false,
      });
      const beforeEnableReads = await page.evaluate(() => window.reactSessionReads);
      const enabled = await page.evaluate(() =>
        window.reactClient.twoFactor.enable({ password: "password123" }),
      );
      expect(enabled.error).toBeNull();
      const enrollment = z
        .strictObject({
          method: z.literal("totp"),
          totpURI: z.string(),
          backupCodes: z.array(z.string().regex(/^[A-Za-z0-9]{5}-[A-Za-z0-9]{5}$/)).length(10),
        })
        .safeParse(enabled.data);
      expect(enrollment.success, "TOTP enrollment and backup-code format").toBe(true);
      const { totpURI } = enrollment.data!;
      const secret = URL.parse(totpURI)?.searchParams.get("secret") ?? "";
      expect(/^[A-Z2-7]{51}[AQ]$/.test(secret), "canonical 32-byte TOTP secret").toBe(true);
      const issuer = "Better Auth";
      const params = new URLSearchParams({ secret, issuer, digits: "6", period: "30" });
      const expectedURI = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(email)}?${params}`;
      expect(totpURI === expectedURI, "TOTP enrollment URI").toBe(true);
      await settledSession(page, {
        userId: owner.data!.user.id,
        twoFactorEnabled: false,
        readsAfter: beforeEnableReads,
      });
      const verified = await page.evaluate(
        (code) => window.reactClient.twoFactor.verifyTotp({ code }),
        await generateCurrentTotp(totpURI),
      );
      expect(verified.error).toBeNull();
      const enrolled = await settledSession(page, {
        userId: owner.data!.user.id,
        twoFactorEnabled: true,
      });
      const signedOut = await page.evaluate(() => window.reactClient.signOut());
      expect(signedOut.error).toBeNull();
      await settledSession(page, { userId: null });
      const beforePending = (await ctx.readUserState({ userId: owner.data!.user.id })) as {
        sessions: unknown[];
      };
      const beforeSignInReads = await page.evaluate(() => window.reactSessionReads);
      const pending = await page.evaluate(
        (email) => window.reactClient.signIn.email({ email, password: "password123" }),
        email,
      );
      expect(pending.error).toBeNull();
      expect(pending.data).toMatchObject({ twoFactorRedirect: true });
      const redirects = await page.evaluate(() => window.reactRedirects);
      expect(redirects).toHaveLength(1);
      expect(redirects[0]!.twoFactorMethods).toContain("totp");
      const pendingState = await settledSession(page, {
        userId: null,
        readsAfter: beforeSignInReads,
      });
      const afterPending = (await ctx.readUserState({ userId: owner.data!.user.id })) as {
        sessions: unknown[];
      };
      expect(afterPending.sessions).toEqual(beforePending.sessions);
      const authenticated = await page.evaluate(
        (code) => window.reactClient.twoFactor.verifyTotp({ code }),
        await generateCurrentTotp(totpURI),
      );
      expect(authenticated.error).toBeNull();
      const afterProof = await settledSession(page, {
        userId: owner.data!.user.id,
        twoFactorEnabled: true,
      });
      expect(await page.evaluate(() => window.reactRedirects)).toEqual(redirects);
      const disabled = await page.evaluate(() =>
        window.reactClient.twoFactor.disable({ password: "password123" }),
      );
      expect(disabled.error).toBeNull();
      const afterDisable = await settledSession(page, {
        userId: owner.data!.user.id,
        twoFactorEnabled: false,
      });
      return ctx.snapshot({
        owner,
        initial,
        enabled: redactTwoFactorPayload(enabled),
        verified,
        enrolled,
        signedOut,
        beforePending,
        pending,
        redirects,
        pendingState,
        afterPending,
        authenticated,
        afterProof,
        disabled,
        afterDisable,
      });
    } finally {
      await browser.close();
    }
  },
  [],
  60_000,
);

compatScenario(
  "React passkey-list hook observes signed registration rename rejection and deletion",
  async (ctx) => {
    const actor = ctx.actor("react-passkey");
    const email = ctx.uniqueEmail("react-passkey");
    const passkeyName = "React credential";
    let ownerId: string | undefined;
    async function storedPasskeys() {
      expect(ownerId, "committed passkey owner").toBeDefined();
      const url = new URL("/__test/passkey-registration-state", ctx.baseURL);
      url.searchParams.set("userId", ownerId!);
      const response = await fetch(url);
      expect(response.status).toBe(200);
      return z
        .object({
          rows: z.array(
            z.object({
              id: z.string(),
              name: z.string().nullable(),
              publicKey: z.string(),
              userId: z.literal(ownerId!),
              credentialID: z.string(),
              counter: z.number(),
              deviceType: z.string(),
              backedUp: z.union([z.literal(0), z.literal(1)]).transform(Boolean),
              transports: z.string().nullable(),
              createdAt: z.string(),
              aaguid: z.string().nullable(),
            }),
          ),
        })
        .parse(await response.json()).rows;
    }

    const modeledActor: typeof actor = {
      ...actor,
      async fetch(input, init) {
        const path = new URL(input instanceof Request ? input.url : input, ctx.baseURL).pathname;
        const list = path.endsWith("/passkey/list-user-passkeys");
        const registration = path.endsWith("/passkey/verify-registration");
        const rename = path.endsWith("/passkey/update-passkey");
        const deletion = path.endsWith("/passkey/delete-passkey");
        const before = list ? await storedPasskeys() : undefined;
        const deleteId = deletion
          ? z.object({ id: z.string() }).parse(JSON.parse(z.string().parse(init?.body))).id
          : undefined;
        const targetExists =
          deleteId !== undefined && (await storedPasskeys()).some((row) => row.id === deleteId);
        const response = await actor.fetch(input, init);
        if (path.endsWith("/sign-up/email") && response.status === 200) {
          ownerId = (await committedFixtureUserByEmail(ctx, email)).id;
        } else if (list) {
          expect(response.status).toBe(200);
          assertExactJsonModelPayload(response, await response.clone().json(), before!);
        } else if (registration || rename) {
          expect(response.status).toBe(200);
          const rows = await storedPasskeys();
          expect(rows, "one enrolled credential").toHaveLength(1);
          assertExactJsonModelPayload(
            response,
            await response.clone().json(),
            rename ? { passkey: rows[0]! } : rows[0]!,
          );
        } else if (deletion) {
          const expected = targetExists
            ? exactJsonResponseOptions(200, { status: true })
            : exactJsonResponseOptions(404, {
                code: "PASSKEY_NOT_FOUND",
                message: "Passkey not found",
              });
          await expected.onResponse({ response });
        }
        return response;
      },
    };
    const { browser, page } = await openProbe(ctx, modeledActor, {
      organizations: false,
      passkeys: true,
    });
    async function list(count: number, name?: string) {
      await page.waitForFunction(
        ({ count, name }) => {
          const node = document.querySelector("#passkeys");
          if (!node) return false;
          const state = JSON.parse(node.textContent!);
          return (
            state.error === null &&
            !state.isPending &&
            !state.isRefetching &&
            state.data?.length === count &&
            (name === undefined || state.data[0]?.name === name)
          );
        },
        { count, name },
      );
      return JSON.parse((await page.locator("#passkeys").textContent())!);
    }
    try {
      await settledSession(page, { userId: null });
      const owner = await page.evaluate(
        (email) =>
          window.reactClient.signUp.email({
            email,
            name: "React Passkey",
            password: "password123",
          }),
        email,
      );
      expect(owner.error).toBeNull();
      await settledSession(page, { userId: owner.data!.user.id });
      const empty = await list(0);
      const options = await page.evaluate(
        (name) => window.reactClient.passkey.generateRegisterOptions({ query: { name } }),
        passkeyName,
      );
      expect(options.error).toBeNull();
      const { challenge, user, ...configuration } = options.data!;
      expect(challenge).toBeTypeOf("string");
      expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(Buffer.from(challenge, "base64url").toString("base64url")).toBe(challenge);
      expect(user).toBeDefined();
      const { id, ...labels } = user;
      expect(id).toBeTypeOf("string");
      expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/);
      const userHandle = Buffer.from(id, "base64url");
      expect(userHandle.toString("base64url")).toBe(id);
      expect(userHandle.toString("latin1")).toMatch(/^[a-z0-9]{32}$/);
      expect({ ...configuration, user: labels }).toStrictEqual({
        rp: { id: new URL(ctx.baseURL).hostname, name: "Better Auth" },
        user: { name: passkeyName, displayName: email },
        pubKeyCredParams: [-8, -7, -257].map((alg) => ({ type: "public-key", alg })),
        timeout: 60_000,
        attestation: "none",
        excludeCredentials: [],
        authenticatorSelection: {
          residentKey: "preferred",
          requireResidentKey: false,
          userVerification: "preferred",
        },
        extensions: { credProps: true },
        hints: [],
      });
      const response = new Authenticator().register(options.data, ctx.baseURL);
      const registered = await page.evaluate(
        ({ response, name }) => window.reactClient.passkey.verifyRegistration({ response, name }),
        { response, name: passkeyName },
      );
      expect(registered.error).toBeNull();
      expect(registered.data!.userId).toBe(owner.data!.user.id);
      const added = await list(1, passkeyName);
      expect(added.data[0].id).toBe(registered.data!.id);
      expect(added.data[0].credentialID).toBe(response.id);
      const renamed = await page.evaluate(
        (id) => window.reactClient.passkey.updatePasskey({ id, name: "Renamed React credential" }),
        registered.data!.id,
      );
      expect(renamed.error).toBeNull();
      const updated = await list(1, "Renamed React credential");
      const rejected = await page.evaluate(() =>
        window.reactClient.passkey.deletePasskey({ id: "missing-react-credential" }),
      );
      expect(rejected.error?.status).toBe(404);
      expect(rejected.error?.code).toBe("PASSKEY_NOT_FOUND");
      expect(await list(1, "Renamed React credential")).toEqual(updated);
      const deleted = await page.evaluate(
        (id) => window.reactClient.passkey.deletePasskey({ id }),
        registered.data!.id,
      );
      expect(deleted.error).toBeNull();
      const afterDelete = await list(0);
      return ctx.snapshot({
        owner,
        empty,
        options,
        registered,
        added,
        renamed,
        updated,
        rejected,
        deleted,
        afterDelete,
      });
    } finally {
      await browser.close();
    }
  },
  [],
  60_000,
);
