import type { BetterAuthClientOptions } from "@better-auth/core";
import { createAuthClient as createSolidClient } from "better-auth/solid";
import { createAuthClient as createVueClient } from "better-auth/vue";
import { createRoot } from "solid-js";
import { expect, vi } from "vitest";
import { effectScope, isRef, shallowRef } from "vue";

import { compatScenario } from "../../../support/scenario";

for (const binding of ["Solid", "Vue"] as const) {
  compatScenario(
    `the published ${binding} session binding hydrates and refetches an authenticated session`,
    async (ctx) => {
      const owner = ctx.actor(`${binding}-session`);
      const signUp = await owner.client.signUp.email({
        email: ctx.uniqueEmail(`${binding}-session`),
        name: "Initial name",
        password: "framework-session-password",
      });
      expect(signUp.error).toBeNull();
      const token = signUp.data!.token;
      let reads = 0;
      const options = {
        baseURL: ctx.baseURL,
        fetchOptions: {
          customFetchImpl(input, init) {
            const url = input instanceof Request ? input.url : input.toString();
            if (new URL(url, ctx.baseURL).pathname.endsWith("/get-session")) reads++;
            return owner.fetch(input, init);
          },
        },
      } satisfies BetterAuthClientOptions;
      const client = binding === "Vue" ? createVueClient(options) : createSolidClient(options);
      const initial = await client.getSession();
      expect(initial.error).toBeNull();
      expect(initial.data?.session.token).toBe(token);
      vi.stubGlobal("window", new EventTarget());
      client.hydrateSession(initial.data!);

      const scope = binding === "Vue" ? effectScope() : undefined;
      const [store, dispose] = scope
        ? ([scope.run(() => client.useSession())!, () => scope.stop()] as const)
        : createRoot((dispose) => [client.useSession(), dispose] as const);
      const session = () => (typeof store === "function" ? store() : store.value);
      const snapshot = () => {
        const { data, isPending, isRefetching, error } = session();
        return { name: data?.user.name ?? null, isPending, isRefetching, error };
      };
      try {
        expect(session().data).toMatchObject({
          session: { token },
          user: { name: "Initial name" },
        });
        expect(reads).toBe(1);
        const hydrated = snapshot();
        await expect.poll(() => [reads, session().isRefetching]).toEqual([2, false]);
        expect(snapshot()).toEqual(hydrated);

        expect((await owner.client.updateUser({ name: "Updated name" })).error).toBeNull();
        await session().refetch();
        expect(session().data).toMatchObject({
          session: { token },
          user: { name: "Updated name" },
        });
        expect(reads).toBe(3);
        const refreshed = snapshot();

        expect((await owner.client.signOut()).error).toBeNull();
        await session().refetch();
        expect(session().data).toBeNull();
        expect(reads).toBe(4);
        const signedOut = snapshot();
        const states = [hydrated, refreshed, signedOut];
        expect(states).toEqual(
          ["Initial name", "Updated name", null].map((name) => ({
            name,
            isPending: false,
            isRefetching: false,
            error: null,
          })),
        );
        return { reads, states };
      } finally {
        dispose();
        vi.unstubAllGlobals();
      }
    },
    ["POST /sign-up/email", "GET /get-session", "POST /update-user", "POST /sign-out"],
  );
}

compatScenario(
  "the published Vue useFetch adapter delegates a relative SSR session request with cookies",
  async (ctx) => {
    const owner = ctx.actor("vue-ssr");
    const response = await owner.fetch(`${ctx.baseURL}/api/auth/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: ctx.uniqueEmail("vue-ssr"),
        name: "Vue SSR",
        password: "framework-session-password",
      }),
    });
    expect(response.status).toBe(200);
    const token = (await response.json()).token;
    const cookie = response.headers
      .getSetCookie()
      .find((entry) => entry.startsWith("better-auth.session_token="))!
      .split(";", 1)[0]!;
    const client = createVueClient({
      basePath: "/api/auth/",
      fetchOptions: { headers: { cookie, "x-unset": undefined } },
    });
    const scope = effectScope();
    try {
      const state = await scope.run(() =>
        client.useSession(async (url, options) => {
          expect(url).toBe("/api/auth/get-session");
          expect(options.key).toBe("better-auth:session:inferred:/api/auth/");
          expect(options.watch).toHaveLength(1);
          expect(isRef(options.watch[0])).toBe(true);
          const headers = new Headers(options.headers);
          expect(headers.get("cookie")).toBe(cookie);
          expect(headers.has("x-unset")).toBe(false);
          const result = await ctx.actor("vue-ssr-incoming").fetch(url, { headers });
          expect(result.status).toBe(200);
          return { data: shallowRef(await result.json()), error: shallowRef(null) };
        }),
      )!;
      expect(state.isPending).toBe(false);
      expect(state.error.value).toBeNull();
      expect(state.data.value).toMatchObject({ session: { token }, user: { name: "Vue SSR" } });
      return { isPending: state.isPending, name: state.data.value!.user.name };
    } finally {
      scope.stop();
    }
  },
  ["POST /sign-up/email", "GET /get-session"],
);
