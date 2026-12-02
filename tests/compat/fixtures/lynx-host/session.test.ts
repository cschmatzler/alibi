import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { act, renderHook, waitFor } from "@lynx-js/react/testing-library";
import { createAuthClient } from "better-auth/lynx";
import { CookieJar } from "tough-cookie";
import { expect, test } from "vitest";

async function observe(baseURL: string) {
  const jar = new CookieJar();
  const origin = new URL(baseURL).origin;
  const reads: string[] = [];
  const options = (trackReads: boolean) => ({
    baseURL,
    fetchOptions: {
      async customFetchImpl(input: RequestInfo | URL, init?: RequestInit) {
        const request = new Request(input, init);
        const url = new URL(request.url);
        if (trackReads && url.pathname.endsWith("/get-session")) reads.push(request.method);
        request.headers.set("origin", origin);
        const cookie = await jar.getCookieString(url.href);
        if (cookie) request.headers.set("cookie", cookie);
        const response = await fetch(request);
        for (const header of response.headers.getSetCookie()) await jar.setCookie(header, url.href);
        return response;
      },
    },
  });
  const actor = createAuthClient(options(false));
  const client = createAuthClient(options(true));
  const signedUp = await actor.signUp.email({
    email: `lynx-${randomUUID()}@example.test`,
    name: "Initial name",
    password: "framework-session-password",
  });
  expect(signedUp.error).toBeNull();
  const token = signedUp.data?.token;
  expect(token).toEqual(expect.any(String));

  const initial = await client.getSession();
  expect(initial.error).toBeNull();
  assert.ok(initial.data);
  expect(initial.data.session.token).toBe(token);
  client.hydrateSession(initial.data);
  const hook = renderHook(() => client.useSession());
  const snapshot = () => {
    const state = hook.result.current;
    assert.ok(state);
    return {
      name: state.data?.user.name ?? null,
      sameSession: state.data?.session.token === token,
      pending: state.isPending,
      error: state.error,
    };
  };
  try {
    const hydrated = snapshot();
    expect(reads).toEqual(["GET"]);
    await waitFor(() => {
      expect(reads).toEqual(["GET", "GET"]);
      expect(hook.result.current).toMatchObject({ isRefetching: false });
    });
    expect((await actor.updateUser({ name: "Updated name" })).error).toBeNull();
    await act(async () => {
      await hook.result.current.refetch();
    });
    const updated = snapshot();
    expect(reads).toEqual(["GET", "GET", "GET"]);
    expect((await actor.signOut()).error).toBeNull();
    await act(async () => {
      await hook.result.current.refetch();
    });
    const signedOut = snapshot();

    expect([hydrated, updated, signedOut]).toEqual([
      { name: "Initial name", sameSession: true, pending: false, error: null },
      { name: "Updated name", sameSession: true, pending: false, error: null },
      { name: null, sameSession: false, pending: false, error: null },
    ]);
    expect(reads).toEqual(["GET", "GET", "GET", "GET"]);
    return { hydrated, updated, signedOut, reads };
  } finally {
    hook.unmount();
  }
}

test("the published Lynx binding hydrates, refetches, and clears both sessions", async () => {
  const { AUTH_BASE_URL_TS, AUTH_BASE_URL_RUST } = process.env;
  if (!AUTH_BASE_URL_TS || !AUTH_BASE_URL_RUST) throw new Error("Set AUTH_BASE_URL_TS and AUTH_BASE_URL_RUST");
  const expected = await observe(AUTH_BASE_URL_TS);
  expect(await observe(AUTH_BASE_URL_RUST)).toEqual(expected);
});
