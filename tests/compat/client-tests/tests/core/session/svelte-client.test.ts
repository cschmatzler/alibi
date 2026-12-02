import { createAuthClient } from "better-auth/svelte";
import { expect, vi } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "the published Svelte session store hydrates and refetches an authenticated session",
  async (ctx) => {
    const owner = ctx.actor("svelte-session");
    const signedUp = await owner.client.signUp.email({
      email: ctx.uniqueEmail("svelte-session"),
      name: "Initial name",
      password: "framework-session-password",
    });
    expect(signedUp.error).toBeNull();
    const token = signedUp.data!.token;
    let reads = 0;
    const client = createAuthClient({
      baseURL: ctx.baseURL,
      fetchOptions: {
        customFetchImpl(input, init) {
          const url = input instanceof Request ? input.url : input.toString();
          if (new URL(url, ctx.baseURL).pathname.endsWith("/get-session")) reads++;
          return owner.fetch(input, init);
        },
      },
    });
    const loaded = await client.getSession();
    expect(loaded.error).toBeNull();
    expect(loaded.data?.session.token).toBe(token);
    expect(reads).toBe(1);
    vi.stubGlobal("window", new EventTarget());
    client.hydrateSession(loaded.data!);
    const store = client.useSession();
    expect(client.useSession()).toBe(store);
    const states: unknown[] = [];
    const unsubscribe = store.subscribe((state) => {
      states.push({
        name: state.data?.user.name ?? null,
        loading: state.isPending,
        refreshing: state.isRefetching,
        error: state.error,
      });
    });
    try {
      expect(store.get()).toMatchObject({
        data: { user: { name: "Initial name" }, session: { token } },
        isPending: false,
        isRefetching: false,
        error: null,
      });
      expect(reads).toBe(1);
      await expect.poll(() => [reads, store.get().isRefetching]).toEqual([2, false]);

      expect((await owner.client.updateUser({ name: "Updated name" })).error).toBeNull();
      await store.get().refetch();
      expect(store.get().data).toMatchObject({
        session: { token },
        user: { name: "Updated name" },
      });
      expect(reads).toBe(3);

      expect((await owner.client.signOut()).error).toBeNull();
      await store.get().refetch();
      expect(store.get()).toMatchObject({
        data: null,
        isPending: false,
        isRefetching: false,
        error: null,
      });
      expect(reads).toBe(4);
      return { reads, states };
    } finally {
      unsubscribe();
      vi.unstubAllGlobals();
    }
  },
  ["POST /sign-up/email", "GET /get-session", "POST /update-user", "POST /sign-out"],
);
