import { apiKeyClient } from "@better-auth/api-key/client";
import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const path = "packages/api-key/src/api-key.test.ts";
const digest = "14ea12c1cb57e87fba1bb3ae78592eb6033f9a035078b83828a4c8bb921adc8f";
const secondaryCases = await selectedPinnedTests(
  path,
  digest,
  ["api-key", "secondary storage"],
  [
    "should create API key in secondary storage",
    "should get API key from secondary storage",
    "should list API keys from secondary storage",
    "should update API key in secondary storage",
    "should delete API key from secondary storage",
    "should verify API key from secondary storage",
    "should set TTL when API key has expiration",
    "should handle metadata in secondary storage",
    "should handle remaining count with secondary storage",
    "should maintain user's API key list in secondary storage",
  ],
);
const fallbackCases = await selectedPinnedTests(
  path,
  digest,
  ["api-key", "secondary-storage-with-fallback"],
  ["should read from secondary storage first"],
);

type Profile = "api-key-storage-secondary" | "api-key-storage-fallback";
type Entry = {
  expiresAt: string | null;
} & (
  | { namespace: "id"; lookup: { id: string }; value: unknown }
  | { namespace: "hash"; lookup: { key: string }; value: unknown }
  | { namespace: "reference"; lookup: { referenceId: string }; value: { id: string }[] }
);
type Snapshot = { store: string; entries: Entry[] }[];

async function storageBindings(ctx: ScenarioContext, profile: Profile) {
  const store = new Map<string, string>();
  const expirationMap = new Map<string, number>();
  const actor = ctx.actor("pinned-api-key-cache", profile);

  async function observeStorage() {
    const snapshot = await ctx.rawRequest({ path: "/__test/api-key-storage/state" });
    expect(snapshot.status).toBe(200);
    const entries = (snapshot.body as Snapshot).find(({ store }) => store === "secondary")?.entries;
    expect(entries).toBeInstanceOf(Array);

    store.clear();
    expirationMap.clear();
    for (const entry of entries!) {
      const index =
        entry.namespace === "reference"
          ? `api-key:by-ref:${entry.lookup.referenceId}`
          : entry.namespace === "id"
            ? `api-key:by-id:${entry.lookup.id}`
            : `api-key:${entry.lookup.key}`;
      const value = entry.namespace === "reference" ? entry.value.map(({ id }) => id) : entry.value;
      store.set(index, JSON.stringify(value));
      if (entry.expiresAt !== null) {
        expirationMap.set(index, (Date.parse(entry.expiresAt) - Date.now()) / 1000);
      }
    }
  }

  const client = createAuthClient({
    baseURL: ctx.baseURL + authProfilePath(profile),
    plugins: [apiKeyClient()],
    fetchOptions: {
      async customFetchImpl(input, init) {
        const response = await actor.fetch(input, { ...init, credentials: "omit" });
        if (
          new URL(input instanceof Request ? input.url : input, ctx.baseURL).pathname.includes(
            "/api-key/",
          )
        ) {
          await observeStorage();
        }
        return response;
      },
    },
  });
  const testUser = {
    email: "key-storage@example.test",
    password: "Password123!",
    name: "Key Storage",
  };
  expect((await client.signUp.email(testUser)).error).toBeNull();

  async function signInWithTestUser() {
    const reset = await ctx.rawRequest({
      path: "/__test/api-key-storage/control",
      method: "POST",
      json: { action: "clear" },
    });
    expect(reset.status).toBe(200);
    store.clear();
    expirationMap.clear();

    const headers = new Headers();
    const result = await client.signIn.email({
      email: testUser.email,
      password: testUser.password,
      fetchOptions: {
        onSuccess({ response }) {
          const cookie = response.headers
            .getSetCookie()
            .find((value) => /^(?:__Secure-)?better-auth\.session_token=/.test(value));
          if (cookie) headers.set("cookie", cookie.split(";", 1)[0]!);
        },
      },
    });
    expect(result.error).toBeNull();
    expect(headers.has("cookie")).toBe(true);
    return { headers, user: result.data!.user };
  }

  async function call(operation: "create" | "verify", body: unknown) {
    const result = await ctx.rawRequest({
      path: `/__test/api-key-storage/${operation}?profile=${profile}`,
      method: "POST",
      json: body,
    });
    expect(result.status).toBe(200);
    await observeStorage();
    return result.body;
  }

  return {
    client,
    signInWithTestUser,
    store,
    expirationMap,
    expect,
    auth: {
      api: {
        createApiKey: ({ body }: { body: unknown }) => call("create", body),
        verifyApiKey: ({ body }: { body: unknown }) => call("verify", body),
      },
    },
  };
}

compatScenario("pinned API key operations observe secondary storage state", async (ctx) => {
  await replayPinnedTests(secondaryCases, await storageBindings(ctx, "api-key-storage-secondary"));
});

compatScenario(
  "pinned API key reads consult secondary storage before database fallback",
  async (ctx) => {
    await replayPinnedTests(fallbackCases, await storageBindings(ctx, "api-key-storage-fallback"));
  },
);
