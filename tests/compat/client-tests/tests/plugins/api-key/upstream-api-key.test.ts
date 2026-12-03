import { API_KEY_ERROR_CODES } from "@better-auth/api-key";
import { apiKeyClient } from "@better-auth/api-key/client";
import { APIError } from "@better-auth/core/error";
import { isAPIError } from "@better-auth/core/utils/is-api-error";
import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import { pinnedServerApi } from "../../../support/assurance/upstream-server-api";
import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const path = "packages/api-key/src/api-key.test.ts";
const digest = "14ea12c1cb57e87fba1bb3ae78592eb6033f9a035078b83828a4c8bb921adc8f";
type Profile = "server-dispatch-api-key" | "server-dispatch-api-key-multi";
const multipleConfigurations = await selectedPinnedTests(
  path,
  digest,
  ["api-key", "multiple configurations"],
  [
    "should create API key with specific configId",
    "should use default config when no configId is provided",
    "should list keys filtered by configId",
    "should verify key and apply correct config rate limits",
    "should get key and resolve correct config",
    "should update key while preserving configId",
    "should delete key from specific config",
  ],
);
const invalidConfigurations = await selectedPinnedTests(
  path,
  digest,
  ["api-key", "multiple configurations"],
  [
    "should throw error when configId array has non-unique configIds",
    "should throw error when configId is missing in array config",
  ],
);
const verificationScopes = await selectedPinnedTests(
  path,
  digest,
  ["api-key", "multiple configurations", "verify scoping by configId"],
  [
    "should verify a non-default key when configId is omitted",
    "should still verify a default key when configId is omitted",
    "should reject a key when scoped to a different configId",
  ],
);
const creation = await selectedPinnedTests(path, digest, "api-key", [
  "should successfully create API keys from client with headers",
  "should fail to create API Keys from server without headers and userId",
  "should fail to create api keys from the client if user id is provided",
  "should successfully create API keys from server with userId",
  "should have the real value from rateLimitEnabled",
  "should have true if the rate limit is undefined",
  "should create the API key with the given name",
  "should create the API key with a name that's shorter than the allowed minimum",
  "should create the API key with a name that's longer than the allowed maximum",
  "should create the API key with the given prefix",
  "should create the API key with a prefix that's shorter than the allowed minimum",
  "should create the API key with a prefix that's longer than the allowed maximum",
  "should create an API key with a custom expiresIn",
  "should create an API key with an expiresIn that's smaller than the allowed minimum",
  "should fail to create an API key with an expiresIn that's larger than the allowed maximum",
  "should fail to create API key when refill interval is provided, but no refill amount",
  "should fail to create API key when refill amount is provided, but no refill interval",
  "should create the API key with the given refill interval & refill amount",
  "should create API Key with custom remaining",
  "should create API Key with remaining explicitly set to null",
  "should create API Key with remaining explicitly set to null and refillAmount and refillInterval are also set",
  "should create API Key with remaining explicitly set to 0 and refillAmount also set",
  "should create API Key with remaining undefined and default value of null is respected with refillAmount and refillInterval provided",
  "should create API key with invalid metadata",
  "should create API key with valid metadata",
  "create API key's returned metadata should be an object",
  "should have the first 6 characters of the key as the start property",
  "should successfully apply custom rate-limit options on the newly created API key",
]);
const management = await selectedPinnedTests(path, digest, "api-key", [
  "verify API key without key and userId",
  "verify API key with invalid key (should fail)",
  "should fail if the API key has no remaining",
  "should fail to update API key name without headers or userId",
  "should update API key name with headers",
  "should fail to update API key name with a length larger than the allowed maximum",
  "should fail to update API key name with a length smaller than the allowed minimum",
  "should fail to update API key with no values to update",
  "should update API key expiresIn value",
  "should update API key remaining count",
  "should fail update the refillInterval value since it requires refillAmount as well",
  "should fail update the refillAmount value since it requires refillInterval as well",
  "should update the refillInterval and refillAmount value",
  "should update API key enable value",
  "should fail to update metadata with invalid metadata type",
  "should update metadata with valid metadata type",
  "update API key's returned metadata should be an object",
  "should not modify lastRequest when updating API key configuration",
  "should not auto-decrement remaining when updating API key",
  "should allow explicit remaining updates via body parameter",
  "verifyApiKey should still update lastRequest",
  "verifyApiKey should still decrement remaining",
  "should get an API key by id",
  "should fail to get an API key by ID that doesn't exist",
  "should successfully receive an object metadata from an API key",
  "should fail to list API keys without headers",
  "should list API keys with headers",
  "should list API keys with metadata as an object",
]);
const pagination = await selectedPinnedTests(
  path,
  digest,
  ["api-key", "list API keys pagination"],
  [
    "should return paginated response with total count",
    "should limit the number of returned API keys",
    "should skip API keys with offset",
    "should support pagination with both limit and offset",
    "should sort API keys by createdAt ascending",
    "should sort API keys by createdAt descending",
    "should sort API keys by name",
    "should combine sorting with pagination",
    "should return empty array when offset exceeds total",
    "should handle string query parameters for limit and offset",
  ],
);
const deletionAndPermissions = await selectedPinnedTests(path, digest, "api-key", [
  "should fail to delete an API key by ID without headers",
  "should delete an API key by ID with headers",
  "should delete an API key by ID with headers using auth-client",
  "should fail to delete an API key by ID that doesn't exist",
  "should create an API key with permissions",
  "should have permissions as an object from getApiKey",
  "should have permissions as an object from verifyApiKey",
  "should create an API key with default permissions",
  "should have valid metadata from key verification results",
  "should verify an API key whose metadata has a constructor key",
  "should verify an API key with matching permissions",
  "should fail to verify an API key with non-matching permissions",
  "should fail to verify when required permissions are specified but API key has no permissions",
  "should update an API key with permissions",
]);

const timestampFields = ["createdAt", "updatedAt", "expiresAt", "lastRequest", "lastRefillAt"];

function restoreKeyDates(value: unknown): unknown {
  if (!value || typeof value !== "object") return value;
  const key = value as Record<string, unknown>;
  return Object.fromEntries(
    Object.entries(key).map(([field, item]) => [
      field,
      typeof item === "string" && timestampFields.includes(field) ? new Date(item) : item,
    ]),
  );
}

async function setup(
  ctx: ScenarioContext,
  profile: Profile = "server-dispatch-api-key",
  issuedKeys?: unknown[],
) {
  const actor = ctx.actor("pinned-api-key", profile);
  const client = createAuthClient({
    baseURL: ctx.baseURL + authProfilePath(profile),
    plugins: [apiKeyClient()],
    fetchOptions: {
      customFetchImpl: (input, init) => actor.fetch(input, { ...init, credentials: "omit" }),
    },
  });
  const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
  const signedUp = await client.signUp.email(testUser);
  expect(signedUp.error).toBeNull();

  const signInWithTestUser = async () => {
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
  };
  const direct = pinnedServerApi(ctx, profile);
  const auth = {
    api: {
      signUpEmail: (options: Parameters<typeof direct>[1]) => direct("signUpEmail", options),
      async createApiKey(options: Parameters<typeof direct>[1]) {
        const issued = await direct("createApiKey", options);
        issuedKeys?.push(issued);
        return restoreKeyDates(issued);
      },
      updateApiKey: async (options: Parameters<typeof direct>[1]) =>
        restoreKeyDates(await direct("updateApiKey", options)),
      getApiKey: async (options: Parameters<typeof direct>[1]) =>
        restoreKeyDates(await direct("getApiKey", options)),
      listApiKeys: (options: Parameters<typeof direct>[1]) => direct("listApiKeys", options),
      verifyApiKey: (options: Parameters<typeof direct>[1]) => direct("verifyApiKey", options),
      deleteApiKey: (options: Parameters<typeof direct>[1]) => direct("deleteApiKey", options),
    },
  };
  const { headers, user } = await signInWithTestUser();
  return {
    auth,
    client,
    headers,
    user,
    signInWithTestUser,
    expect,
    isAPIError,
    ERROR_CODES: API_KEY_ERROR_CODES,
  };
}

compatScenario(
  "pinned API key creation assertions run through both clients and server APIs",
  async (ctx) => {
    await replayPinnedTests(creation, { ...(await setup(ctx)), firstApiKey: undefined });
  },
);

compatScenario(
  "pinned API key management assertions retain state across operations",
  async (ctx) => {
    const bindings = await setup(ctx);
    const first = await bindings.client.apiKey.create({}, { headers: bindings.headers });
    expect(first.error).toBeNull();
    const testBindings = { ...bindings, firstApiKey: first.data };
    await replayPinnedTests(
      [...management, ...pagination, ...deletionAndPermissions],
      testBindings,
    );
  },
);

compatScenario("pinned API key configurations retain their scope and quotas", async (ctx) => {
  const issuedKeys: unknown[] = [];
  await replayPinnedTests(
    [...multipleConfigurations, ...verificationScopes],
    await setup(ctx, "server-dispatch-api-key-multi", issuedKeys),
  );
  return issuedKeys;
});

compatScenario(
  "API key startup checks for missing configuration IDs before duplicates",
  async (ctx) => {
    const cases: (string | null)[][] = [
      ["duplicate", "duplicate"],
      ["valid", null],
    ];
    for (let mask = 0; mask < 1024; mask++) {
      cases.push(
        Array.from(
          { length: 5 },
          (_, position) =>
            ["", "shared", "default", `label-${position}`][(mask >> (position * 2)) & 3]!,
        ),
      );
    }
    const expected = cases.map((ids) => ({
      error: ids.some((id) => !id)
        ? "configId is required for each API key configuration in the api-key plugin."
        : new Set(ids).size < ids.length
          ? "configId must be unique for each API key configuration in the api-key plugin."
          : null,
    }));
    const receipt = await ctx.rawRequest({
      method: "POST",
      path: "/api/auth/__test/context-defaults",
      json: cases.map((apiKeyConfigurationIds) => ({ apiKeyConfigurationIds })),
    });
    expect(receipt.status).toBe(200);
    expect(receipt.body).toEqual(expected);

    const actual = receipt.body as typeof expected;
    const byInput = new Map(cases.map((ids, index) => [JSON.stringify(ids), actual[index]!]));
    await replayPinnedTests(invalidConfigurations, {
      expect,
      apiKey(configurations: { configId?: string }[]) {
        const observed = byInput.get(
          JSON.stringify(configurations.map(({ configId }) => configId ?? null)),
        );
        if (!observed) throw new Error("Missing API key configuration observation");
        if (observed.error) throw new Error(observed.error);
      },
    });
  },
  [],
  60_000,
);
