import { createHash } from "node:crypto";

import { apiKeyClient } from "@better-auth/api-key/client";
import { createAuthClient } from "better-auth/client";
import { organizationClient } from "better-auth/client/plugins";
import { expect } from "vitest";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";
import { fixtureAuthResponseFetch } from "../../../support/fixture-auth-response";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";
import { createTracingFetch, type TraceEntry } from "../../../support/trace";
import { exactOrganizationCreate } from "../organization/response-models";

type Data = Record<string, any>;
const profiles = [
  "api-key-storage-secondary",
  "api-key-storage-custom",
  "api-key-storage-fallback",
  "api-key-storage-custom-fallback",
  "api-key-storage-deferred",
  "api-key-storage-fallback-deferred",
] as const;
type Profile = (typeof profiles)[number] | "api-key-storage-many-groups";
async function control(ctx: ScenarioContext, input: Data) {
  const response = await ctx.rawRequest({
    path: "/__test/api-key-storage/control",
    method: "POST",
    json: input,
  });
  expect(response.status).toBe(200);
  return response.body as Data;
}
async function snapshot(ctx: ScenarioContext) {
  const stores = await ctx.rawRequest({ path: "/__test/api-key-storage/state" });
  const sql = await ctx.rawRequest({ path: "/__test/api-key-storage/database" });
  expect(stores.status).toBe(200);
  expect(sql.status).toBe(200);
  return { stores: stores.body as Data[], database: sql.body as Data[] };
}
function entries(state: Awaited<ReturnType<typeof snapshot>>, store: string) {
  return state.stores.find((value) => value.store === store)!.entries as Data[];
}
function cached(
  state: Awaited<ReturnType<typeof snapshot>>,
  store: string,
  id: string,
  namespace = "hash",
) {
  return entries(state, store).find(
    (entry) => entry.namespace === namespace && entry.value.id === id,
  );
}
function cachedRows(state: Awaited<ReturnType<typeof snapshot>>, store: string, ids: string[]) {
  return ids.map((id) => cached(state, store, id, "id")!.value as Data);
}
function metadataOrderedRows(
  state: Awaited<ReturnType<typeof snapshot>>,
  referenceId: string,
  ids: string[],
  direction: "asc" | "desc",
) {
  const store = "group-0";
  const index = entries(state, store).find(
    (entry) => entry.namespace === "reference" && entry.lookup.referenceId === referenceId,
  );
  expect(index?.value).toEqual(ids.map((id) => ({ id })));
  // These cohorts contain nulls and values whose relational order is their
  // string order. Sort the stored values before decoding the public metadata.
  return cachedRows(state, store, ids).sort((left, right) => {
    const a = left.metadata === null ? null : String(left.metadata);
    const b = right.metadata === null ? null : String(right.metadata);
    if (a === b) return 0;
    const order = a === null || (b !== null && a < b) ? -1 : 1;
    return direction === "asc" ? order : -order;
  });
}
function publicApiKey(row: Data) {
  const date = (value: string | number | null) =>
    value === null ? null : new Date(value).toISOString();
  return {
    configId: row.configId,
    createdAt: date(row.createdAt),
    enabled: row.enabled,
    expiresAt: date(row.expiresAt),
    id: row.id,
    lastRefillAt: date(row.lastRefillAt),
    lastRequest: date(row.lastRequest),
    metadata: typeof row.metadata === "string" ? JSON.parse(row.metadata) : row.metadata,
    name: row.name,
    permissions: row.permissions == null ? null : JSON.parse(row.permissions),
    prefix: row.prefix,
    rateLimitEnabled: row.rateLimitEnabled,
    rateLimitMax: row.rateLimitMax,
    rateLimitTimeWindow: row.rateLimitTimeWindow,
    referenceId: row.referenceId,
    refillAmount: row.refillAmount,
    refillInterval: row.refillInterval,
    remaining: row.remaining,
    requestCount: row.requestCount,
    start: row.start,
    updatedAt: date(row.updatedAt),
  };
}
function exactPublicBody(
  expected: Parameters<typeof assertExactJsonModelPayload>[2],
  status = 200,
) {
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      expect(response.status).toBe(status);
      assertExactJsonModelPayload(response, await response.clone().json(), expected);
    },
  };
}
const keyNotFoundResponse = exactPublicBody(
  { code: "KEY_NOT_FOUND", message: "API Key not found" },
  404,
);
const nonMemberResponse = exactPublicBody(
  {
    code: "USER_NOT_MEMBER_OF_ORGANIZATION",
    message: "You are not a member of the organization that owns this API key.",
  },
  403,
);
const deleteSuccessResponse = exactPublicBody({ success: true });

function exactListBody(
  rows: Data[],
  { total = rows.length, limit, offset }: { total?: number; limit?: number; offset?: number } = {},
) {
  return exactPublicBody({
    apiKeys: rows.map(publicApiKey),
    total,
    ...(limit !== undefined && { limit }),
    ...(offset !== undefined && { offset }),
  });
}
function exactUpdatedKey(readRow: () => Promise<Data>) {
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      await exactPublicBody(publicApiKey(await readRow())).onResponse({ response });
    },
  };
}
function hash(key: string) {
  return createHash("sha256").update(key).digest("base64url");
}
function exactCreatedKey(ctx: ScenarioContext, store: string, sequence: number) {
  // These scenarios reset the fixture's deterministic key generator in setup.
  const key = `public-application-storage-credential-${String(sequence).padStart(8, "0")}`;
  const hashed = hash(key);
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      expect(response.status).toBe(200);
      const state = await snapshot(ctx);
      const stored = entries(state, store).find(
        (entry) => entry.namespace === "hash" && entry.lookup.key === hashed,
      );
      expect(stored?.value.key).toBe(hashed);
      const expected = { ...publicApiKey(stored!.value), key };
      assertExactJsonModelPayload(response, await response.clone().json(), expected);
    },
  };
}
function indexes(
  state: Awaited<ReturnType<typeof snapshot>>,
  store: string,
  key: Data,
  fallback: boolean,
) {
  const byHash = cached(state, store, key.id)!;
  const byId = cached(state, store, key.id, "id")!;
  expect(byHash).toBeDefined();
  expect(byId).toBeDefined();
  expect(byHash.value).toEqual(byId.value);
  expect(byHash.lookup).toEqual({ key: hash(key.key) });
  expect(byId.lookup).toEqual({ id: key.id });
  expect(byHash.value).toMatchObject({
    id: key.id,
    referenceId: key.referenceId,
    configId: key.configId,
    key: hash(key.key),
  });
  for (const entry of [byHash, byId]) {
    if (key.expiresAt === null) expect(entry.expiresAt).toBeNull();
    else {
      const expiry = new Date(key.expiresAt).getTime();
      expect(Date.parse(entry.expiresAt)).toBeGreaterThan(expiry - 1001);
      expect(Date.parse(entry.expiresAt)).toBeLessThanOrEqual(expiry + 1);
    }
  }
  const reference = entries(state, store).find(
    (entry) => entry.namespace === "reference" && entry.lookup.referenceId === key.referenceId,
  );
  if (!fallback) {
    expect(reference).toBeDefined();
    expect(reference!.expiresAt).toBeNull();
    expect(reference!.value).toContainEqual({ id: key.id });
  }
  expect(state.database.some((row) => row.id === key.id)).toBe(fallback);
}
async function setup(ctx: ScenarioContext, profile: Profile, exactSignup = false) {
  await control(ctx, { action: "reset" });
  const client = (actor: string) => {
    const fetch = ctx.actor(actor, profile).fetch;
    return createAuthClient({
      baseURL: `${ctx.baseURL}/__test/profiles/${profile}/api/auth`,
      plugins: [apiKeyClient(), organizationClient()],
      fetchOptions: {
        customFetchImpl: exactSignup
          ? fixtureAuthResponseFetch(ctx, fetch, { shape: "username" })
          : fetch,
      },
    });
  };
  const owner = client("storage-owner");
  const foreign = client("storage-foreign");
  const signup = await owner.signUp.email({
    name: "Storage Owner",
    email: ctx.uniqueEmail("storage-owner"),
    password: "password123",
  });
  const other = await foreign.signUp.email({
    name: "Storage Foreign",
    email: ctx.uniqueEmail("storage-foreign"),
    password: "password123",
  });
  expect(signup.error).toBeNull();
  expect(other.error).toBeNull();
  const fallback = profile.includes("fallback");
  const deferred = profile.includes("deferred");
  const store =
    profile === "api-key-storage-secondary" || profile === "api-key-storage-fallback"
      ? "secondary"
      : "custom";
  const verify = (key: string, extra: Data = {}) =>
    ctx.rawRequest({
      path: `/__test/api-key-storage/verify?profile=${profile}`,
      method: "POST",
      json: { key, ...extra },
    });
  return {
    owner,
    foreign,
    ownerId: signup.data!.user.id,
    foreignId: other.data!.user.id,
    fallback,
    deferred,
    store,
    verify,
    signup: ctx.snapshot(signup),
    other: ctx.snapshot(other),
  };
}

compatScenario(
  "API key cache-only lifecycle preserves a split UTF-16 starting character in both indexes",
  async (ctx) => {
    const profile = "api-key-storage-secondary";
    const { owner, store, verify } = await setup(ctx, profile);
    const configId = "split-start";
    const created = await owner.apiKey.create({ configId, name: "Split prefix" });
    expect(created.error).toBeNull();
    const key = created.data!;
    expect(key.key.startsWith("😀")).toBe(true);
    const start = "\ud83d";
    expect(key.start).toBe(start);

    const cachedUnits = () =>
      control(ctx, {
        action: "starting-characters",
        store,
        keyId: key.id,
        hash: hash(key.key),
      });
    const expected = [[0xd83d], [0xd83d]];
    expect((await cachedUnits()).units).toEqual(expected);

    const read = await owner.apiKey.get({ query: { id: key.id, configId } });
    expect(read.error).toBeNull();
    expect(read.data?.start).toBe(start);
    const listed = await owner.apiKey.list({ query: { configId, sortBy: "start" } });
    expect(listed.error).toBeNull();
    expect(listed.data?.apiKeys).toMatchObject([{ id: key.id, start }]);

    const updated = await owner.apiKey.update({ keyId: key.id, configId, name: "Updated prefix" });
    expect(updated.error).toBeNull();
    expect(updated.data).toMatchObject({ name: "Updated prefix", start });
    const checked = await verify(key.key, { configId });
    expect(checked.status).toBe(200);
    expect(checked.body).toMatchObject({ valid: true, key: { id: key.id, start } });
    expect((await cachedUnits()).units).toEqual(expected);

    const removed = await owner.apiKey.delete({ keyId: key.id, configId });
    expect(removed.error).toBeNull();
    const after = await cachedUnits();
    expect(after.units).toEqual([null, null]);
    return after;
  },
);

compatScenario(
  "API key record IDs follow the configured database generator across storage modes",
  async (ctx) => {
    const profile = "api-key-storage-secondary";
    await setup(ctx, profile);
    const fetchImpl = ctx.actor("storage-owner", profile).fetch;
    const randomId = /^[a-zA-Z0-9]{32}$/;
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
    const cases = [
      { profile, name: "default", id: randomId },
      { profile: "api-key-storage-custom-id", name: "custom", id: /^configured-apikey-record$/ },
      { profile: "api-key-storage-custom-id", name: "empty", id: randomId },
      { profile: "api-key-storage-custom-id", name: "false", id: randomId },
      { profile: "api-key-storage-serial-id", name: "serial", id: randomId },
      { profile: "api-key-storage-uuid-id", name: "uuid", id: uuid },
      { profile: "api-key-storage-fallback", name: "database", id: randomId },
    ];
    const clientFor = (profile: string) =>
      createAuthClient({
        baseURL: `${ctx.baseURL}/__test/profiles/${profile}/api/auth`,
        plugins: [apiKeyClient()],
        fetchOptions: { customFetchImpl: fetchImpl },
      });
    const results = [];
    let defaultKeyId: string | undefined;
    for (const [index, { profile, name, id }] of cases.entries()) {
      const client = clientFor(profile);
      const created = await client.apiKey.create({
        name,
        fetchOptions: exactCreatedKey(ctx, "secondary", index + 1),
      });
      expect(created.error).toBeNull();
      expect(created.data!.id).toMatch(id);
      const state = await snapshot(ctx);
      indexes(state, "secondary", created.data!, profile === "api-key-storage-fallback");
      const keyId = created.data!.id;
      const retrieved = await client.apiKey.get({
        query: { id: keyId },
        fetchOptions: exactPublicBody(publicApiKey(cachedRows(state, "secondary", [keyId])[0]!)),
      });
      expect(retrieved.error).toBeNull();
      expect(retrieved.data).toMatchObject({ id: created.data!.id, name });
      results.push(ctx.snapshot(retrieved));
      if (index === 0) defaultKeyId = keyId;
    }
    // Read the committed cache row after the update. Keep this final write
    // separate from the record-ID observations above.
    const keyId = defaultKeyId!;
    const updated = await clientFor(profile).apiKey.update({
      keyId,
      name: "Renamed default",
      fetchOptions: exactUpdatedKey(async () => {
        const receipt = await fetch(new URL("/__test/api-key-storage/state", ctx.baseURL));
        expect(receipt.status).toBe(200);
        const stores = (await receipt.json()) as Data[];
        const entry = stores
          .find((value) => value.store === "secondary")!
          .entries.find((entry: Data) => entry.namespace === "id" && entry.lookup.id === keyId);
        expect(entry).toBeDefined();
        return entry.value;
      }),
    });
    expect(updated.error).toBeNull();
    expect(updated.data?.name).toBe("Renamed default");
    return results;
  },
  ["POST /api-key/create", "GET /api-key/get", "POST /api-key/update"],
);

for (const profile of profiles) {
  compatScenario(
    `api-key ${profile} application indexes preserve authority, TTL, fallback, SDK deletion, refill, exhaustion and expiry`,
    async (ctx) => {
      const s = await setup(ctx, profile, true);
      const observations: Data[] = [];
      const target = await s.owner.apiKey.create({
        name: "a-target",
        metadata: { application: { meaning: "retained" } },
        expiresIn: 120.5,
        fetchOptions: exactCreatedKey(ctx, s.store, 1),
      });
      const foreign = await s.foreign.apiKey.create({ name: "foreign-key" });
      const other = await s.owner.apiKey.create({ name: "b-other", configId: "other" });
      expect(target.error).toBeNull();
      expect(foreign.error).toBeNull();
      expect(other.error).toBeNull();
      const key = target.data!;
      const initial = await snapshot(ctx);
      indexes(initial, s.store, key, s.fallback);
      expect(cached(initial, s.store, key.id)!.value.metadata).toEqual({
        application: { meaning: "retained" },
      });
      expect(cached(initial, s.store, key.id)!.expiresAt).not.toBeNull();
      expect(cached(initial, s.store, foreign.data!.id)!.expiresAt).toBeNull();
      if (s.store === "custom") expect(entries(initial, "secondary")).toEqual([]);
      const foreignState = await ctx.readUserState({ userId: s.foreignId });
      const denied = [
        await s.foreign.apiKey.get({ query: { id: key.id }, fetchOptions: keyNotFoundResponse }),
        await s.foreign.apiKey.update({
          keyId: key.id,
          name: "stolen",
          fetchOptions: keyNotFoundResponse,
        }),
        await s.foreign.apiKey.delete({ keyId: key.id, fetchOptions: keyNotFoundResponse }),
        await s.owner.apiKey.get({
          query: { id: key.id, configId: "other" },
          fetchOptions: keyNotFoundResponse,
        }),
      ];
      const deniedVerification = [
        await s.verify(key.key, { configId: "other" }),
        await s.verify(key.key, { permissions: { resource: ["write"] } }),
      ];
      expect(denied.every((value) => value.error !== null)).toBe(true);
      expect(deniedVerification.every((value) => (value.body as Data).valid === false)).toBe(true);
      expect(await snapshot(ctx)).toEqual(initial);
      observations.push({ initial, denied: ctx.snapshot(denied), deniedVerification });
      const [firstRow, secondRow] = cachedRows(initial, s.store, [key.id, other.data!.id]);
      const first = await s.owner.apiKey.list({
        query: { limit: 1, sortBy: "name", sortDirection: "asc" },
        fetchOptions: exactListBody([firstRow!], { total: 2, limit: 1 }),
      });
      const second = await s.owner.apiKey.list({
        query: { limit: 1, offset: 1, sortBy: "name", sortDirection: "asc" },
        fetchOptions: exactListBody([secondRow!], { total: 2, limit: 1, offset: 1 }),
      });
      expect(first.data!.total).toBe(2);
      expect(first.data!.apiKeys.map((row) => row.name)).toEqual(["a-target"]);
      expect(second.data!.apiKeys.map((row) => row.name)).toEqual(["b-other"]);
      const listed = await snapshot(ctx);
      indexes(listed, s.store, key, s.fallback);
      observations.push({ first: ctx.snapshot(first), second: ctx.snapshot(second), listed });
      const isolated = await s.owner.apiKey.create({ name: "isolated-key", configId: "isolated" });
      expect(isolated.error).toBeNull();
      const beforeIsolation = await snapshot(ctx);
      await control(ctx, { action: "configure", failure: "get", store: "isolated" });
      const selected = await s.owner.apiKey.list({
        query: { configId: "default", sortBy: "name" },
      });
      expect(selected.error).toBeNull();
      expect(selected.data!.apiKeys.map((row) => row.id)).toEqual([key.id]);
      expect(await snapshot(ctx)).toEqual(beforeIsolation);
      await control(ctx, { action: "configure" });
      observations.push({
        isolated: ctx.snapshot(isolated),
        selected: ctx.snapshot(selected),
        beforeIsolation,
      });
      const deletionTarget = await s.owner.apiKey.create({ name: "sdk-deletion-target" });
      expect(deletionTarget.error).toBeNull();
      for (const [deletedKey, deletionStore] of [
        [deletionTarget.data!, s.store],
        [isolated.data!, "isolated"],
      ] as const) {
        const deletionList = await s.owner.apiKey.list({
          query: { configId: deletedKey.configId! },
        });
        expect(deletionList.error).toBeNull();
        expect(deletionList.data!.apiKeys.map((row) => row.id)).toContain(deletedKey.id);
        const beforeDeletion = await snapshot(ctx);
        indexes(beforeDeletion, deletionStore, deletedKey, s.fallback);
        const referenceBefore = entries(beforeDeletion, deletionStore).find(
          (entry) =>
            entry.namespace === "reference" && entry.lookup.referenceId === deletedKey.referenceId,
        )!;
        expect(referenceBefore.value).toContainEqual({ id: deletedKey.id });
        const deleted = await s.owner.apiKey.delete({
          keyId: deletedKey.id,
          configId: deletedKey.configId!,
          fetchOptions: deleteSuccessResponse,
        });
        expect(deleted.error).toBeNull();
        expect(deleted.data).toEqual({ success: true });
        const afterDeletion = await snapshot(ctx);
        expect(cached(afterDeletion, deletionStore, deletedKey.id)).toBeUndefined();
        expect(cached(afterDeletion, deletionStore, deletedKey.id, "id")).toBeUndefined();
        const remainingReferences = referenceBefore.value.filter(
          (row: Data) => row.id !== deletedKey.id,
        );
        const referenceAfter = entries(afterDeletion, deletionStore).find(
          (entry) =>
            entry.namespace === "reference" && entry.lookup.referenceId === deletedKey.referenceId,
        );
        if (s.fallback || remainingReferences.length === 0) expect(referenceAfter).toBeUndefined();
        else expect(referenceAfter).toEqual({ ...referenceBefore, value: remainingReferences });
        expect(afterDeletion.database).toEqual(
          beforeDeletion.database.filter((row) => row.id !== deletedKey.id),
        );
        for (const beforeStore of beforeDeletion.stores) {
          const afterStore = afterDeletion.stores.find(
            (value) => value.store === beforeStore.store,
          )!;
          if (beforeStore.store !== deletionStore) expect(afterStore).toEqual(beforeStore);
          else {
            const unrelated = (entry: Data) =>
              entry.namespace === "reference"
                ? entry.lookup.referenceId !== deletedKey.referenceId
                : entry.value.id !== deletedKey.id;
            expect(afterStore.entries.filter(unrelated)).toEqual(
              beforeStore.entries.filter(unrelated),
            );
          }
        }
        const missingAfterDeletion = await s.owner.apiKey.get({
          query: { id: deletedKey.id, configId: deletedKey.configId! },
          fetchOptions: keyNotFoundResponse,
        });
        expect(missingAfterDeletion.error?.code).toBe("KEY_NOT_FOUND");
        expect(await snapshot(ctx)).toEqual(afterDeletion);
        observations.push({
          deletionList: ctx.snapshot(deletionList),
          beforeDeletion,
          deleted: ctx.snapshot(deleted),
          afterDeletion,
          missingAfterDeletion: ctx.snapshot(missingAfterDeletion),
        });
      }
      // A stale reference index is real application data; it must not grant another user's row.
      await control(ctx, {
        action: "misindex",
        store: s.store,
        referenceId: s.ownerId,
        keyId: foreign.data!.id,
      });
      const misindexed = await snapshot(ctx);
      const rejectedList = await s.owner.apiKey.list({ query: { configId: "default" } });
      expect(rejectedList.error).toBeNull();
      expect(rejectedList.data!.apiKeys).toEqual([]);
      expect(await snapshot(ctx)).toEqual(misindexed);
      observations.push({ misindexed, rejectedList: ctx.snapshot(rejectedList) });
      await control(ctx, { action: "clear" });
      if (s.fallback) {
        const row = initial.database.find((row) => row.id === key.id)!;
        const reload = await s.owner.apiKey.get({
          query: { id: key.id },
          fetchOptions: exactPublicBody(publicApiKey(row)),
        });
        expect(reload.error).toBeNull();
        const loaded = await snapshot(ctx);
        indexes(loaded, s.store, key, true);
        expect(entries(loaded, s.store).filter((entry) => entry.namespace === "reference")).toEqual(
          [],
        );
        observations.push({ reload: ctx.snapshot(reload), loaded });
        const list = await s.owner.apiKey.list({
          query: { configId: "default", limit: 1, sortBy: "name" },
        });
        expect(list.data!.total).toBe(1);
        observations.push({ list: ctx.snapshot(list), state: await snapshot(ctx) });
      } else {
        const missing = await s.owner.apiKey.get({
          query: { id: key.id },
          fetchOptions: keyNotFoundResponse,
        });
        expect(missing.error).not.toBeNull();
        expect((await snapshot(ctx)).database).toEqual([]);
        observations.push({ missing: ctx.snapshot(missing), state: await snapshot(ctx) });
      }
      const quota = await s.owner.apiKey.create({ name: "quota-target" });
      expect(quota.error).toBeNull();
      await control(ctx, {
        action: "patch",
        keyId: quota.data!.id,
        database: s.fallback,
        patch: {
          remaining: 0,
          refillAmount: 3,
          refillInterval: 60000,
          lastRefillAt: "1970-01-01T00:00:00.000Z",
        },
      });
      const due = await snapshot(ctx);
      const usageDates = (row: Data) => ({
        lastRefillAt: row.lastRefillAt,
        lastRequest: row.lastRequest,
        updatedAt: row.updatedAt,
      });
      const consumed = [];
      let firstRefill: string | undefined;
      for (let count = 0; count < 3; count++) {
        const startedAt = Date.now();
        const value = await s.verify(quota.data!.key);
        const finishedAt = Date.now();
        expect(value.body).toMatchObject({ valid: true, error: null, key: { id: quota.data!.id } });
        const dates = usageDates((value.body as Data).key);
        const withinVerification = (date: string) => {
          expect(Date.parse(date)).toBeGreaterThanOrEqual(startedAt);
          expect(Date.parse(date)).toBeLessThanOrEqual(finishedAt);
        };
        if (count === 0) {
          withinVerification(dates.lastRefillAt);
          firstRefill = dates.lastRefillAt;
        }
        expect(dates.lastRefillAt).toBe(firstRefill);
        withinVerification(dates.lastRequest);
        withinVerification(dates.updatedAt);
        await control(ctx, { action: "drain" });
        const state = await snapshot(ctx);
        for (const index of ["hash", "id"]) {
          const current = cached(state, s.store, quota.data!.id, index)!.value;
          expect(current.remaining).toBe(2 - count);
          expect(usageDates(current)).toEqual(dates);
        }
        consumed.push({ value, state });
      }
      const exhaustedState = await snapshot(ctx);
      const exhausted = await s.verify(quota.data!.key);
      expect((exhausted.body as Data).error.code).toBe("USAGE_EXCEEDED");
      await control(ctx, { action: "drain" });
      expect(await snapshot(ctx)).toEqual(exhaustedState);
      observations.push({ due, consumed, exhausted });
      await control(ctx, {
        action: "patch",
        keyId: quota.data!.id,
        database: s.fallback,
        patch: { expiresAt: "1970-01-01T00:00:00.000Z" },
      });
      const beforeExpiry = await snapshot(ctx);
      for (const index of ["hash", "id"]) {
        expect(usageDates(cached(beforeExpiry, s.store, quota.data!.id, index)!.value)).toEqual(
          usageDates(cached(exhaustedState, s.store, quota.data!.id, index)!.value),
        );
      }
      const expired = await s.verify(quota.data!.key);
      expect((expired.body as Data).error.code).toBe("KEY_EXPIRED");
      await control(ctx, { action: "drain" });
      const afterExpiry = await snapshot(ctx);
      expect(cached(afterExpiry, s.store, quota.data!.id)).toBeUndefined();
      expect(afterExpiry.database.some((row) => row.id === quota.data!.id)).toBe(false);
      observations.push({ beforeExpiry, expired, afterExpiry });
      expect(await ctx.readUserState({ userId: s.foreignId })).toEqual(foreignState);
      return {
        signup: s.signup,
        other: s.other,
        target: ctx.snapshot(target),
        foreign: ctx.snapshot(foreign),
        otherKey: ctx.snapshot(other),
        deletionTarget: ctx.snapshot(deletionTarget),
        observations,
        foreignState,
      };
    },
  );
}

function pendingVerification(
  ctx: ScenarioContext,
  profile: Profile,
  key: string,
  actor = "storage-verification",
) {
  const traces: TraceEntry[] = [];
  let finished = false;
  const pending = createTracingFetch(
    ctx.baseURL,
    actor,
    traces,
  )(`/__test/api-key-storage/verify?profile=${profile}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ key }),
    signal: AbortSignal.timeout(5000),
  }).then(async (response) => {
    finished = true;
    return { status: response.status, body: (await response.json()) as Data };
  });
  return { pending, traces, finished: () => finished };
}
for (const profile of profiles) {
  compatScenario(
    `api-key ${profile} usage merges into the current application row at its awaited or deferred boundary`,
    async (ctx) => {
      const s = await setup(ctx, profile);
      const created = await s.owner.apiKey.create({
        name: "merge-target",
        metadata: { application: { meaning: "keep-current" } },
      });
      expect(created.error).toBeNull();
      const key = created.data!;
      await control(ctx, {
        action: "patch",
        keyId: key.id,
        database: s.fallback,
        patch: { remaining: 4 },
      });
      const before = await snapshot(ctx);
      await control(ctx, {
        action: "configure",
        store: s.store,
        holdAt: s.fallback ? 1 : 2,
        captureBeforeWait: s.fallback,
      });
      const work = pendingVerification(ctx, profile, key.key);
      let paused;
      let changed;
      let response;
      try {
        await control(ctx, { action: "wait", count: 1 });
        paused = await snapshot(ctx);
        expect(paused).toEqual(before);
        if (s.deferred && !s.fallback) {
          response = await work.pending;
          expect(response.body).toMatchObject({
            valid: true,
            key: { name: "merge-target", remaining: 3 },
          });
        } else expect(work.finished()).toBe(false);
        await control(ctx, {
          action: "patch",
          keyId: key.id,
          database: s.fallback,
          cache: !s.fallback,
          patch: { name: "current-row", remaining: 77 },
        });
        changed = await snapshot(ctx);
      } finally {
        await control(ctx, { action: "release" });
      }
      response ??= await work.pending;
      ctx.recordTransport(work.traces);
      await control(ctx, { action: "drain" });
      const merged = await snapshot(ctx);
      expect(response.body).toMatchObject({
        valid: true,
        key: {
          name: s.deferred && !s.fallback ? "merge-target" : "current-row",
          remaining: s.fallback ? 76 : 3,
        },
      });
      expect(cached(merged, s.store, key.id)!.value).toMatchObject({
        name: "current-row",
        remaining: s.fallback ? 76 : 3,
        metadata: { application: { meaning: "keep-current" } },
      });
      expect(cached(merged, s.store, key.id)!.value).toEqual(
        cached(merged, s.store, key.id, "id")!.value,
      );
      if (s.fallback) expect(merged.database.find((row) => row.id === key.id)!.remaining).toBe(76);
      else expect(merged.database).toEqual([]);
      await control(ctx, { action: "expire-cache", keyId: key.id });
      const expiredCache = await snapshot(ctx);
      const read = await s.owner.apiKey.get({ query: { id: key.id } });
      expect(read.error === null).toBe(s.fallback);
      const reloaded = await snapshot(ctx);
      if (s.fallback) indexes(reloaded, s.store, key, true);
      else expect(cached(reloaded, s.store, key.id, "id")).toBeUndefined();
      return {
        signup: s.signup,
        other: s.other,
        created: ctx.snapshot(created),
        before,
        paused,
        changed,
        response,
        merged,
        expiredCache,
        read: ctx.snapshot(read),
        reloaded,
      };
    },
  );
  compatScenario(
    `api-key ${profile} partial index writes preserve actual storage effects and retries`,
    async (ctx) => {
      const s = await setup(ctx, profile);
      const observations: Data[] = [];
      const issuedIds: string[] = [];
      for (const operation of [
        "set-hash",
        "set-id",
        s.fallback ? "delete-reference" : "set-reference",
      ]) {
        const created = await s.owner.apiKey.create({ name: `write-${operation}` });
        expect(created.error).toBeNull();
        const key = created.data!;
        issuedIds.push(key.id);
        await control(ctx, {
          action: "patch",
          keyId: key.id,
          database: s.fallback,
          patch: { remaining: 4 },
        });
        const listModel = s.fallback
          ? undefined
          : exactListBody(cachedRows(await snapshot(ctx), s.store, issuedIds));
        const listed = await s.owner.apiKey.list({
          query: { configId: "default" },
          ...(listModel && { fetchOptions: listModel }),
        });
        expect(listed.error).toBeNull();
        const before = await snapshot(ctx);
        await control(ctx, { action: "configure", failure: operation, store: s.store });
        const failed = await s.verify(key.key);
        await control(ctx, { action: "drain" });
        const partial = await snapshot(ctx);
        expect((failed.body as Data).valid).toBe(s.deferred && !s.fallback);
        expect(cached(partial, s.store, key.id)!.value.remaining).toBe(
          operation === "set-hash" ? 4 : 3,
        );
        expect(cached(partial, s.store, key.id, "id")!.value.remaining).toBe(
          operation === "set-id" ? 4 : 3,
        );
        if (s.fallback) {
          expect(partial.database.find((row) => row.id === key.id)!.remaining).toBe(3);
          expect(entries(partial, s.store).some((entry) => entry.namespace === "reference")).toBe(
            operation === "delete-reference",
          );
        }
        await control(ctx, { action: "configure" });
        const retry = await s.verify(key.key);
        expect(retry.body).toMatchObject({ valid: true, error: null });
        await control(ctx, { action: "drain" });
        const settled = await snapshot(ctx);
        expect(cached(settled, s.store, key.id)!.value.remaining).toBe(
          !s.fallback && operation === "set-hash" ? 3 : 2,
        );
        expect(cached(settled, s.store, key.id)!.value).toEqual(
          cached(settled, s.store, key.id, "id")!.value,
        );
        observations.push({
          created: ctx.snapshot(created),
          listed: ctx.snapshot(listed),
          operation,
          before,
          failed,
          partial,
          retry,
          settled,
        });
      }
      return { signup: s.signup, other: s.other, observations };
    },
  );
  compatScenario(
    `api-key ${profile} same-snapshot admission retains configured store consistency`,
    async (ctx) => {
      const s = await setup(ctx, profile);
      const created = await s.owner.apiKey.create({ name: "concurrent-target" });
      expect(created.error).toBeNull();
      const key = created.data!;
      await control(ctx, {
        action: "patch",
        keyId: key.id,
        database: s.fallback,
        patch: { remaining: 1 },
      });
      const before = await snapshot(ctx);
      await control(ctx, {
        action: "configure",
        store: s.store,
        holdAt: 0,
        captureBeforeWait: true,
      });
      const work = [
        pendingVerification(ctx, profile, key.key, "storage-concurrent"),
        pendingVerification(ctx, profile, key.key, "storage-concurrent"),
      ];
      let paused;
      try {
        await control(ctx, { action: "wait", count: 2 });
        expect(work.every((item) => !item.finished())).toBe(true);
        paused = await snapshot(ctx);
        expect(paused).toEqual(before);
      } finally {
        await control(ctx, { action: "release" });
      }
      const outcomes = await Promise.all(
        work.map(async (item) => ({ response: await item.pending, traces: item.traces })),
      );
      outcomes.sort((a, b) => Number(a.response.body.valid) - Number(b.response.body.valid));
      ctx.recordTransport(outcomes.flatMap((item) => item.traces));
      const responses = outcomes.map((item) => item.response);
      expect(responses.filter((item) => item.body.valid).length).toBe(s.fallback ? 1 : 2);
      await control(ctx, { action: "drain" });
      const admitted = await snapshot(ctx);
      expect(cached(admitted, s.store, key.id)!.value.remaining).toBe(0);
      if (s.fallback) expect(admitted.database.find((row) => row.id === key.id)!.remaining).toBe(0);
      else expect(admitted.database).toEqual([]);
      const exhausted = await s.verify(key.key);
      expect((exhausted.body as Data).error.code).toBe("USAGE_EXCEEDED");
      await control(ctx, { action: "drain" });
      const retired = await snapshot(ctx);
      expect(cached(retired, s.store, key.id)).toBeUndefined();
      expect(cached(retired, s.store, key.id, "id")).toBeUndefined();
      expect(retired.database.some((row) => row.id === key.id)).toBe(false);
      return {
        signup: s.signup,
        other: s.other,
        created: ctx.snapshot(created),
        before,
        paused,
        responses,
        admitted,
        exhausted,
        retired,
      };
    },
  );
  compatScenario(
    `api-key ${profile} a failing hash write returns while initiated ID storage remains pending`,
    async (ctx) => {
      const s = await setup(ctx, profile);
      const created = await s.owner.apiKey.create({ name: "pending-write-target" });
      expect(created.error).toBeNull();
      const key = created.data!;
      await control(ctx, {
        action: "patch",
        keyId: key.id,
        database: s.fallback,
        patch: { remaining: 4 },
      });
      const listed = await s.owner.apiKey.list({ query: { configId: "default" } });
      const before = await snapshot(ctx);
      await control(ctx, {
        action: "configure",
        failure: "set-hash",
        store: s.store,
        holdOperation: "set-id",
      });
      const work = pendingVerification(ctx, profile, key.key);
      let paused;
      let response;
      try {
        const blocked = await control(ctx, { action: "wait", count: 1 });
        expect(blocked.pending).toBe(1);
        response = await work.pending;
        expect(response.body.valid).toBe(s.deferred && !s.fallback);
        paused = await snapshot(ctx);
        expect(cached(paused, s.store, key.id)!.value.remaining).toBe(4);
        expect(cached(paused, s.store, key.id, "id")!.value.remaining).toBe(4);
        if (s.fallback) {
          expect(paused.database.find((row) => row.id === key.id)!.remaining).toBe(3);
          expect(
            entries(paused, s.store).filter((entry) => entry.namespace === "reference"),
          ).toEqual([]);
        }
      } finally {
        await control(ctx, { action: "release" });
      }
      ctx.recordTransport(work.traces);
      await control(ctx, { action: "drain" });
      const settled = await snapshot(ctx);
      expect(cached(settled, s.store, key.id)!.value.remaining).toBe(4);
      expect(cached(settled, s.store, key.id, "id")!.value.remaining).toBe(3);
      await control(ctx, { action: "configure" });
      const retry = await s.verify(key.key);
      expect(retry.body).toMatchObject({ valid: true, error: null });
      await control(ctx, { action: "drain" });
      const repaired = await snapshot(ctx);
      expect(cached(repaired, s.store, key.id)!.value).toEqual(
        cached(repaired, s.store, key.id, "id")!.value,
      );
      return {
        signup: s.signup,
        other: s.other,
        created: ctx.snapshot(created),
        listed: ctx.snapshot(listed),
        before,
        paused,
        response,
        settled,
        retry,
        repaired,
      };
    },
  );
  compatScenario(
    `api-key ${profile} partial deletion failures retain started index effects and database authority`,
    async (ctx) => {
      const s = await setup(ctx, profile);
      const observations: Data[] = [];
      for (const operation of ["delete-hash", "delete-id", "delete-reference"]) {
        const created = await s.owner.apiKey.create({ name: `retire-${operation}` });
        expect(created.error).toBeNull();
        const key = created.data!;
        const listed = await s.owner.apiKey.list({ query: { configId: "default" } });
        expect(listed.error).toBeNull();
        await control(ctx, {
          action: "patch",
          keyId: key.id,
          database: s.fallback,
          patch: { expiresAt: "1970-01-01T00:00:00.000Z" },
        });
        const before = await snapshot(ctx);
        await control(ctx, {
          action: "configure",
          failure: operation,
          store: s.store,
          holdOperation: operation === "delete-hash" ? "delete-id" : "",
        });
        const work = pendingVerification(ctx, profile, key.key);
        let response;
        let paused;
        try {
          if (operation === "delete-hash") await control(ctx, { action: "wait", count: 1 });
          response = await work.pending;
          expect(response.body.valid).toBe(false);
          expect(response.body.error.code).toBe(s.deferred ? "KEY_EXPIRED" : "INVALID_API_KEY");
          if (operation === "delete-hash") {
            paused = await snapshot(ctx);
            expect(cached(paused, s.store, key.id)).toBeDefined();
            expect(cached(paused, s.store, key.id, "id")).toBeDefined();
          }
        } finally {
          await control(ctx, { action: "release" });
        }
        ctx.recordTransport(work.traces);
        await control(ctx, { action: "drain" });
        const partial = await snapshot(ctx);
        expect(!!cached(partial, s.store, key.id)).toBe(operation === "delete-hash");
        expect(!!cached(partial, s.store, key.id, "id")).toBe(operation === "delete-id");
        expect(partial.database.some((row) => row.id === key.id)).toBe(s.fallback);
        await control(ctx, { action: "configure" });
        const retry = await s.verify(key.key);
        expect((retry.body as Data).valid).toBe(false);
        await control(ctx, { action: "drain" });
        const retried = await snapshot(ctx);
        observations.push({
          created: ctx.snapshot(created),
          listed: ctx.snapshot(listed),
          operation,
          before,
          response,
          paused: paused ?? null,
          partial,
          retry,
          retried,
        });
      }
      return { signup: s.signup, other: s.other, observations };
    },
  );
}
for (const profile of profiles.filter((profile) => profile.includes("fallback"))) {
  compatScenario(
    `api-key ${profile} a failed first list group preserves independently started fallback cache writes`,
    async (ctx) => {
      const s = await setup(ctx, profile);
      const created = await s.owner.apiKey.create({
        name: "group-default",
        metadata: { literal: "object" },
        fetchOptions: exactCreatedKey(ctx, s.store, 1),
      });
      const isolated = await s.owner.apiKey.create({
        name: "group-isolated",
        configId: "isolated",
        metadata: ["2"],
        fetchOptions: exactCreatedKey(ctx, "isolated", 2),
      });
      expect(created.error).toBeNull();
      expect(isolated.error).toBeNull();
      const first = await s.owner.apiKey.create({ name: "aaa-first", metadata: null });
      expect(first.error).toBeNull();
      await control(ctx, { action: "clear" });
      const before = await snapshot(ctx);
      const defaultId = created.data!.id;
      const isolatedId = isolated.data!.id;
      const firstId = first.data!.id;
      const databaseRows = (...ids: string[]) =>
        ids.map((id) => before.database.find((row) => row.id === id)!);
      await control(ctx, {
        action: "configure",
        failure: "get",
        store: s.store,
        holdStore: "isolated",
        holdOperation: "set-reference",
      });
      const failed = await s.owner.apiKey.list();
      expect(failed.error).not.toBeNull();
      let barrier;
      let paused;
      try {
        barrier = await control(ctx, { action: "wait", count: 1 });
        expect(barrier.pending).toBe(1);
        paused = await snapshot(ctx);
        expect(cached(paused, "isolated", created.data!.id)).toBeDefined();
        expect(cached(paused, "isolated", isolated.data!.id)).toBeDefined();
        expect(cached(paused, "isolated", first.data!.id)).toBeDefined();
        expect(entries(paused, "isolated").some((entry) => entry.namespace === "reference")).toBe(
          false,
        );
        expect(entries(paused, s.store)).toEqual([]);
        expect(paused.database).toEqual(before.database);
      } finally {
        await control(ctx, { action: "release" });
      }
      await control(ctx, { action: "drain" });
      const partial = await snapshot(ctx);
      expect(cached(partial, "isolated", created.data!.id)).toBeDefined();
      expect(cached(partial, "isolated", isolated.data!.id)).toBeDefined();
      expect(entries(partial, s.store)).toEqual([]);
      expect(partial.database).toEqual(before.database);
      await control(ctx, { action: "configure" });
      const retry = await s.owner.apiKey.list({
        query: { sortBy: "name" },
        fetchOptions: exactListBody(databaseRows(firstId, defaultId, isolatedId)),
      });
      expect(retry.error).toBeNull();
      expect(retry.data!.apiKeys.map((row) => row.name)).toEqual([
        "aaa-first",
        "group-default",
        "group-isolated",
      ]);
      const repaired = await snapshot(ctx);
      await control(ctx, { action: "clear" });
      const descending = await s.owner.apiKey.list({
        query: { configId: "default", sortBy: "name", sortDirection: "desc" },
        fetchOptions: exactListBody(databaseRows(defaultId, firstId)),
      });
      expect(descending.error).toBeNull();
      expect(descending.data!.apiKeys.map((row) => row.name)).toEqual([
        "group-default",
        "aaa-first",
      ]);
      const sortedCache = await snapshot(ctx);
      expect(
        entries(sortedCache, s.store).find((entry) => entry.namespace === "reference")!.value,
      ).toEqual([{ id: isolated.data!.id }, { id: created.data!.id }, { id: first.data!.id }]);
      await control(ctx, { action: "clear" });
      const insertion = await s.owner.apiKey.list({
        query: { configId: "default" },
        fetchOptions: exactListBody(databaseRows(defaultId, firstId)),
      });
      expect(insertion.error).toBeNull();
      expect(insertion.data!.apiKeys.map((row) => row.name)).toEqual([
        "group-default",
        "aaa-first",
      ]);
      const insertionCache = await snapshot(ctx);
      expect(
        entries(insertionCache, s.store).find((entry) => entry.namespace === "reference")!.value,
      ).toEqual([{ id: created.data!.id }, { id: isolated.data!.id }, { id: first.data!.id }]);
      expect(insertionCache.database).toEqual(before.database);
      await control(ctx, { action: "clear" });
      const databaseMetadata = await s.owner.apiKey.list({
        query: { sortBy: "metadata" },
        fetchOptions: exactListBody(databaseRows(isolatedId, firstId, defaultId)),
      });
      expect(databaseMetadata.error).toBeNull();
      expect(databaseMetadata.data!.apiKeys.map((row) => row.name)).toEqual([
        "group-isolated",
        "aaa-first",
        "group-default",
      ]);
      const metadataRefill = await snapshot(ctx);
      expect(
        entries(metadataRefill, s.store).find((entry) => entry.namespace === "reference")!.value,
      ).toEqual([{ id: isolated.data!.id }, { id: first.data!.id }, { id: created.data!.id }]);
      const cacheMetadata = await s.owner.apiKey.list({
        query: { sortBy: "metadata" },
        fetchOptions: exactListBody(
          cachedRows(metadataRefill, s.store, [firstId, isolatedId, defaultId]),
        ),
      });
      expect(cacheMetadata.error).toBeNull();
      expect(cacheMetadata.data!.apiKeys.map((row) => row.name)).toEqual([
        "aaa-first",
        "group-isolated",
        "group-default",
      ]);
      expect(await snapshot(ctx)).toEqual(metadataRefill);
      await control(ctx, { action: "clear" });
      const databaseMetadataDescending = await s.owner.apiKey.list({
        query: { sortBy: "metadata", sortDirection: "desc" },
        fetchOptions: exactListBody(databaseRows(defaultId, firstId, isolatedId)),
      });
      expect(databaseMetadataDescending.error).toBeNull();
      expect(databaseMetadataDescending.data!.apiKeys.map((row) => row.name)).toEqual([
        "group-default",
        "aaa-first",
        "group-isolated",
      ]);
      const descendingMetadataRefill = await snapshot(ctx);
      expect(
        entries(descendingMetadataRefill, s.store).find((entry) => entry.namespace === "reference")!
          .value,
      ).toEqual([{ id: created.data!.id }, { id: first.data!.id }, { id: isolated.data!.id }]);
      const cacheMetadataDescending = await s.owner.apiKey.list({
        query: { sortBy: "metadata", sortDirection: "desc" },
        fetchOptions: exactListBody(
          cachedRows(descendingMetadataRefill, s.store, [defaultId, isolatedId, firstId]),
        ),
      });
      expect(cacheMetadataDescending.error).toBeNull();
      expect(cacheMetadataDescending.data!.apiKeys.map((row) => row.name)).toEqual([
        "group-default",
        "group-isolated",
        "aaa-first",
      ]);
      expect(await snapshot(ctx)).toEqual(descendingMetadataRefill);
      expect(descendingMetadataRefill.database).toEqual(before.database);
      return {
        signup: s.signup,
        other: s.other,
        created: ctx.snapshot(created),
        isolated: ctx.snapshot(isolated),
        first: ctx.snapshot(first),
        before,
        failed: ctx.snapshot(failed),
        barrier,
        paused,
        partial,
        retry: ctx.snapshot(retry),
        repaired,
        descending: ctx.snapshot(descending),
        sortedCache,
        insertion: ctx.snapshot(insertion),
        insertionCache,
        databaseMetadata: ctx.snapshot(databaseMetadata),
        metadataRefill,
        cacheMetadata: ctx.snapshot(cacheMetadata),
        databaseMetadataDescending: ctx.snapshot(databaseMetadataDescending),
        descendingMetadataRefill,
        cacheMetadataDescending: ctx.snapshot(cacheMetadataDescending),
      };
    },
  );
}
for (const profile of profiles) {
  compatScenario(
    `api-key ${profile} application storage preserves organization ownership and configuration scope`,
    async (ctx) => {
      const s = await setup(ctx, profile);
      const organization = await s.owner.organization.create({
        name: "Storage Organization",
        slug: "storage-organization",
        fetchOptions: exactOrganizationCreate(ctx, "storage-organization"),
      });
      expect(organization.error).toBeNull();
      const created = await s.owner.apiKey.create({
        name: "organization-key",
        configId: "organization",
        organizationId: organization.data!.id,
        fetchOptions: exactCreatedKey(ctx, s.store, 1),
      });
      expect(created.error).toBeNull();
      const key = created.data!;
      const before = await snapshot(ctx);
      indexes(before, s.store, key, s.fallback);
      const user = await ctx.readUserState({ userId: s.foreignId });
      const rejected = [
        await s.foreign.apiKey.get({
          query: { id: key.id, configId: "organization" },
          fetchOptions: nonMemberResponse,
        }),
        await s.foreign.apiKey.update({
          keyId: key.id,
          configId: "organization",
          name: "stolen-org-key",
          fetchOptions: nonMemberResponse,
        }),
        await s.foreign.apiKey.delete({
          keyId: key.id,
          configId: "organization",
          fetchOptions: nonMemberResponse,
        }),
        await s.foreign.apiKey.create({
          name: "foreign-org-key",
          configId: "organization",
          organizationId: organization.data!.id,
          fetchOptions: nonMemberResponse,
        }),
        await s.foreign.apiKey.list({
          query: { configId: "organization", organizationId: organization.data!.id },
          fetchOptions: nonMemberResponse,
        }),
        await s.owner.apiKey.get({
          query: { id: key.id, configId: "default" },
          fetchOptions: keyNotFoundResponse,
        }),
      ];
      expect(rejected.every((value) => value.error !== null)).toBe(true);
      expect(await snapshot(ctx)).toEqual(before);
      expect(await ctx.readUserState({ userId: s.foreignId })).toEqual(user);
      const userList = await s.owner.apiKey.list({
        query: { configId: "default" },
        fetchOptions: exactListBody([]),
      });
      const orgList = await s.owner.apiKey.list({
        query: { configId: "organization", organizationId: organization.data!.id },
        fetchOptions: exactListBody(cachedRows(before, s.store, [key.id])),
      });
      expect(userList.data!.apiKeys).toEqual([]);
      expect(orgList.data!.apiKeys.map((row) => row.id)).toEqual([key.id]);
      const listed = await snapshot(ctx);
      await control(ctx, { action: "configure", failure: "get", store: s.store });
      const readFailure = await s.owner.apiKey.get({
        query: { id: key.id, configId: "organization" },
      });
      expect(readFailure.error?.status).toBe(500);
      expect(await snapshot(ctx)).toEqual(listed);
      await control(ctx, { action: "configure" });
      const row = cachedRows(listed, s.store, [key.id])[0]!;
      const read = await s.owner.apiKey.get({
        query: { id: key.id, configId: "organization" },
        fetchOptions: exactPublicBody(publicApiKey(row)),
      });
      expect(read.error).toBeNull();
      const after = await snapshot(ctx);
      expect(after).toEqual(listed);
      return {
        signup: s.signup,
        other: s.other,
        organization: ctx.snapshot(organization),
        created: ctx.snapshot(created),
        before,
        rejected: ctx.snapshot(rejected),
        user,
        userList: ctx.snapshot(userList),
        orgList: ctx.snapshot(orgList),
        listed,
        readFailure: ctx.snapshot(readFailure),
        read: ctx.snapshot(read),
        after,
      };
    },
  );
}

compatScenario(
  "api-key api-key-storage-many-groups a later failing group rejects while the first of 32 groups remains held",
  async (ctx) => {
    const profile = "api-key-storage-many-groups";
    const s = await setup(ctx, profile, true);
    const created = await s.owner.apiKey.create({
      name: "first-group",
      configId: "group-0",
      fetchOptions: exactCreatedKey(ctx, "group-0", 1),
    });
    const later = await s.owner.apiKey.create({
      name: "last-group",
      configId: "group-31",
      fetchOptions: exactCreatedKey(ctx, "group-31", 2),
    });
    expect(created.error).toBeNull();
    expect(later.error).toBeNull();
    const before = await snapshot(ctx);
    indexes(before, "group-0", created.data!, false);
    indexes(before, "group-31", later.data!, false);
    await control(ctx, {
      action: "configure",
      failure: "get",
      store: "group-31",
      holdOperation: "get-reference",
      holdStore: "group-0",
    });
    const actor = ctx.actor("storage-owner", profile);
    const client = createAuthClient({
      baseURL: `${ctx.baseURL}/__test/profiles/${profile}/api/auth`,
      plugins: [apiKeyClient()],
      fetchOptions: {
        customFetchImpl: (input, init) =>
          actor.fetch(input, { ...init, signal: AbortSignal.timeout(5000) }),
      },
    });
    const pending = client.apiKey.list();
    let failed;
    let paused;
    try {
      await control(ctx, { action: "wait", count: 1 });
      failed = await pending;
      expect(failed.error?.status).toBe(500);
      paused = await snapshot(ctx);
      expect(paused).toEqual(before);
    } finally {
      await control(ctx, { action: "release" });
    }
    await control(ctx, { action: "drain" });
    const settled = await snapshot(ctx);
    expect(settled).toEqual(before);
    await control(ctx, { action: "configure" });
    const retry = await s.owner.apiKey.list({ query: { sortBy: "name" } });
    expect(retry.error).toBeNull();
    expect(retry.data!.apiKeys.map((row) => row.configId)).toEqual(["group-0", "group-31"]);
    return {
      signup: s.signup,
      other: s.other,
      created: ctx.snapshot(created),
      later: ctx.snapshot(later),
      before,
      failed: ctx.snapshot(failed),
      paused,
      settled,
      retry: ctx.snapshot(retry),
      repaired: await snapshot(ctx),
    };
  },
);

compatScenario(
  "api-key api-key-storage-custom list ID reads preserve Source concurrency bound and result order",
  async (ctx) => {
    const profile = "api-key-storage-custom";
    const s = await setup(ctx, profile);
    const issued = [];
    const issuedIds: string[] = [];
    for (let index = 0; index < 12; index++) {
      const created = await s.owner.apiKey.create({
        name: `bounded-${String(index).padStart(2, "0")}`,
      });
      expect(created.error).toBeNull();
      issued.push(ctx.snapshot(created));
      issuedIds.push(created.data!.id);
    }
    const before = await snapshot(ctx);
    await control(ctx, { action: "configure", store: "custom", holdOperation: "get-id" });
    let finished = false;
    const marker = "ordered-storage-read";
    const pending = s.owner.apiKey
      .list({
        query: { configId: "default" },
        fetchOptions: {
          ...exactListBody(cachedRows(before, "custom", issuedIds)),
          headers: { "x-storage-observer": marker },
        },
      })
      .then((result) => {
        finished = true;
        return result;
      });
    const heldKeys = issuedIds.slice(0, 10).map((id) => "api-key:by-id:" + id);
    const contexts = (count: number) =>
      Array.from({ length: count }, () => ({ path: "/api-key/list", marker }));
    let barrier;
    let paused;
    try {
      const response = await ctx
        .actor("storage-barrier", profile)
        .fetch("/__test/api-key-storage/control", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ action: "wait", count: 10 }),
          signal: AbortSignal.timeout(5000),
        });
      expect(response.status).toBe(200);
      barrier = await response.json();
      expect(barrier).toEqual({ entered: 10, pending: 10 });
      expect(finished).toBe(false);
      expect(await control(ctx, { action: "held-key-order" })).toEqual({
        keys: heldKeys,
        contexts: contexts(10),
      });
      paused = await snapshot(ctx);
      expect(paused).toEqual(before);
    } finally {
      await control(ctx, { action: "release" });
    }
    const listed = await pending;
    expect(listed.error).toBeNull();
    expect(listed.data!.apiKeys.map((row) => row.name)).toEqual(
      Array.from({ length: 12 }, (_, index) => `bounded-${String(index).padStart(2, "0")}`),
    );
    await control(ctx, { action: "drain" });
    expect(await control(ctx, { action: "held-key-order" })).toEqual({
      keys: heldKeys,
      contexts: contexts(20),
    });
    const after = await snapshot(ctx);
    expect(after).toEqual(before);
    return {
      signup: s.signup,
      other: s.other,
      issued,
      before,
      barrier,
      paused,
      listed: ctx.snapshot(listed),
      after,
    };
  },
);

compatScenario(
  "api-key api-key-storage-many-groups sorts each backend before group concatenation filtering and pagination",
  async (ctx) => {
    const profile = "api-key-storage-many-groups";
    const s = await setup(ctx, profile);
    const issued = [];
    for (const [name, configId, metadata, permissions] of [
      ["zulu-b", "group-0", { literal: "object" }, { zeta: ["read"] }],
      ["alpha-b", "group-31", ["2"], { zeta: ["read"] }],
      ["zulu-a", "group-0", null, { alpha: ["read"] }],
      ["alpha-a", "group-31", ["10"], undefined],
    ] as const) {
      const created = await ctx.rawRequest({
        path: `/__test/api-key-storage/create?profile=${profile}`,
        method: "POST",
        json: { userId: s.ownerId, name, configId, metadata, permissions },
      });
      expect(created.status).toBe(200);
      issued.push(created);
    }
    const before = await snapshot(ctx);
    const stored = ["group-0", "group-31"].flatMap((store) =>
      entries(before, store)
        .filter((entry) => entry.namespace === "id")
        .map((entry) => entry.value as Data),
    );
    const rowsByName = (...names: string[]) =>
      names.map((name) => stored.find((row) => row.name === name)!);
    const insertion = await s.owner.apiKey.list({
      fetchOptions: exactListBody(rowsByName("zulu-b", "zulu-a", "alpha-b", "alpha-a")),
    });
    expect(insertion.error).toBeNull();
    expect(insertion.data!.apiKeys.map((row) => row.name)).toEqual([
      "zulu-b",
      "zulu-a",
      "alpha-b",
      "alpha-a",
    ]);
    const ascending = await s.owner.apiKey.list({
      query: { sortBy: "name" },
      fetchOptions: exactListBody(rowsByName("zulu-a", "zulu-b", "alpha-a", "alpha-b")),
    });
    expect(ascending.error).toBeNull();
    expect(ascending.data!.apiKeys.map((row) => row.name)).toEqual([
      "zulu-a",
      "zulu-b",
      "alpha-a",
      "alpha-b",
    ]);
    const descending = await s.owner.apiKey.list({
      query: { sortBy: "name", sortDirection: "desc" },
    });
    expect(descending.error).toBeNull();
    expect(descending.data!.apiKeys.map((row) => row.name)).toEqual([
      "zulu-b",
      "zulu-a",
      "alpha-b",
      "alpha-a",
    ]);
    const paged = await s.owner.apiKey.list({
      query: { sortBy: "name", offset: 1, limit: 2 },
      fetchOptions: exactListBody(rowsByName("zulu-b", "alpha-a"), {
        total: 4,
        offset: 1,
        limit: 2,
      }),
    });
    expect(paged.error).toBeNull();
    expect(paged.data!.apiKeys.map((row) => row.name)).toEqual(["zulu-b", "alpha-a"]);
    const selected = await s.owner.apiKey.list({
      query: { configId: "group-31", sortBy: "name", offset: 1, limit: 1 },
      fetchOptions: exactListBody(rowsByName("alpha-b"), { total: 2, offset: 1, limit: 1 }),
    });
    expect(selected.error).toBeNull();
    expect(selected.data!.apiKeys.map((row) => row.name)).toEqual(["alpha-b"]);
    const byKey = await s.owner.apiKey.list({ query: { sortBy: "key" } });
    expect(byKey.error).toBeNull();
    const hashOrder = ["group-0", "group-31"].flatMap((store) =>
      entries(before, store)
        .filter((entry) => entry.namespace === "hash")
        .sort((a, b) => (a.value.key < b.value.key ? -1 : a.value.key > b.value.key ? 1 : 0))
        .map((entry) => entry.value.name),
    );
    expect(byKey.data!.apiKeys.map((row) => row.name)).toEqual(hashOrder);
    const metadataAscending = await s.owner.apiKey.list({ query: { sortBy: "metadata" } });
    expect(metadataAscending.error).toBeNull();
    expect(metadataAscending.data!.apiKeys.map((row) => row.name)).toEqual([
      "zulu-a",
      "zulu-b",
      "alpha-a",
      "alpha-b",
    ]);
    const metadataDescending = await s.owner.apiKey.list({
      query: { sortBy: "metadata", sortDirection: "desc" },
    });
    expect(metadataDescending.error).toBeNull();
    expect(metadataDescending.data!.apiKeys.map((row) => row.name)).toEqual([
      "zulu-b",
      "zulu-a",
      "alpha-b",
      "alpha-a",
    ]);
    const permissionsAscending = await s.owner.apiKey.list({ query: { sortBy: "permissions" } });
    expect(permissionsAscending.error).toBeNull();
    expect(permissionsAscending.data!.apiKeys.map((row) => row.name)).toEqual([
      "zulu-a",
      "zulu-b",
      "alpha-a",
      "alpha-b",
    ]);
    const permissionsDescending = await s.owner.apiKey.list({
      query: { sortBy: "permissions", sortDirection: "desc" },
    });
    expect(permissionsDescending.error).toBeNull();
    expect(permissionsDescending.data!.apiKeys.map((row) => row.name)).toEqual([
      "zulu-b",
      "zulu-a",
      "alpha-b",
      "alpha-a",
    ]);
    const after = await snapshot(ctx);
    expect(after).toEqual(before);
    const legacyMetadata = {
      literal: "legacy application metadata",
      timestamp: "2024-01-02T03:04:05.000Z",
      nested: { key: "literal-cache-data", id: "literal-row", referenceId: "literal-owner" },
    };
    const legacyRawMetadata = JSON.stringify({
      ...legacyMetadata,
      timestamp: "2024-01-02T03:04:05Z",
    });
    const legacyMutation = await control(ctx, {
      action: "patch",
      keyId: (issued[0]!.body as Data).id,
      patch: { metadata: legacyRawMetadata },
    });
    const beforeLegacyRead = await snapshot(ctx);
    const legacyId = (issued[0]!.body as Data).id;
    const legacyRow = cachedRows(beforeLegacyRead, "group-0", [legacyId])[0]!;
    const legacyGet = await s.owner.apiKey.get({
      query: { id: legacyId, configId: "group-0" },
      fetchOptions: exactPublicBody(publicApiKey({ ...legacyRow, metadata: legacyMetadata })),
    });
    expect(legacyGet.error).toBeNull();
    expect((ctx.snapshot(legacyGet) as Data).data.metadata).toEqual(legacyMetadata);
    const legacyList = await s.owner.apiKey.list({
      query: { configId: "group-0", sortBy: "metadata" },
      fetchOptions: exactListBody([
        rowsByName("zulu-a")[0]!,
        { ...legacyRow, metadata: legacyMetadata },
      ]),
    });
    expect(legacyList.error).toBeNull();
    expect(
      (ctx.snapshot(legacyList) as Data).data.apiKeys.find((row: Data) => row.name === "zulu-b")!
        .metadata,
    ).toEqual(legacyMetadata);
    const afterLegacyRead = await snapshot(ctx);
    expect(afterLegacyRead).toEqual(beforeLegacyRead);
    const uncoercible = await s.owner.apiKey.create({
      name: "uncoercible-metadata",
      configId: "group-0",
      metadata: { toString: 0 },
      fetchOptions: exactCreatedKey(ctx, "group-0", 5),
    });
    expect(uncoercible.error).toBeNull();
    const beforeFailure = await snapshot(ctx);
    const coercionFailure = await s.owner.apiKey.list({
      query: { configId: "group-0", sortBy: "metadata" },
    });
    expect(coercionFailure.error?.status).toBe(500);
    const afterFailure = await snapshot(ctx);
    expect(afterFailure).toEqual(beforeFailure);
    return {
      signup: s.signup,
      other: s.other,
      issued,
      before,
      insertion: ctx.snapshot(insertion),
      ascending: ctx.snapshot(ascending),
      descending: ctx.snapshot(descending),
      paged: ctx.snapshot(paged),
      selected: ctx.snapshot(selected),
      byKey: ctx.snapshot(byKey),
      metadataAscending: ctx.snapshot(metadataAscending),
      metadataDescending: ctx.snapshot(metadataDescending),
      permissionsAscending: ctx.snapshot(permissionsAscending),
      permissionsDescending: ctx.snapshot(permissionsDescending),
      after,
      legacyRawMetadata,
      legacyMutation,
      beforeLegacyRead,
      legacyGet: ctx.snapshot(legacyGet),
      legacyList: ctx.snapshot(legacyList),
      afterLegacyRead,
      uncoercible: ctx.snapshot(uncoercible),
      beforeFailure,
      coercionFailure: ctx.snapshot(coercionFailure),
      afterFailure,
    };
  },
);

compatScenario(
  "api-key api-key-storage-many-groups large issued metadata lists retain null-first stable JavaScript string coercion",
  async (ctx) => {
    const profile = "api-key-storage-many-groups";
    const s = await setup(ctx, profile);
    const boxedIssued = [];
    for (let index = 0; index < 3; index++) {
      const created = await s.owner.apiKey.create({
        name: `boxed-${index}`,
        configId: "group-0",
        metadata: { initial: "SDK-created row" },
        fetchOptions: exactCreatedKey(ctx, "group-0", index + 1),
      });
      expect(created.error).toBeNull();
      boxedIssued.push(created);
    }
    const boxedPermutations = [];
    // Independently observed Source trusted creation serializes boxed Number(3),
    // String("10") and String("2") to these cache shapes. JSON HTTP cannot carry
    // boxed objects; install their actual serialized values at application IO.
    for (const metadata of [
      [3, "10", "2"],
      [3, "2", "10"],
      ["10", 3, "2"],
      ["10", "2", 3],
      ["2", 3, "10"],
      ["2", "10", 3],
    ]) {
      const mutations = [];
      for (let index = 0; index < boxedIssued.length; index++) {
        mutations.push(
          await control(ctx, {
            action: "patch",
            keyId: boxedIssued[index]!.data!.id,
            patch: { metadata: metadata[index] },
          }),
        );
      }
      const before = await snapshot(ctx);
      for (let index = 0; index < boxedIssued.length; index++) {
        expect(cached(before, "group-0", boxedIssued[index]!.data!.id)!.value.metadata).toEqual(
          metadata[index],
        );
      }
      const ascending = await s.owner.apiKey.list({
        query: { configId: "group-0", sortBy: "metadata" },
      });
      const descending = await s.owner.apiKey.list({
        query: { configId: "group-0", sortBy: "metadata", sortDirection: "desc" },
      });
      expect(ascending.error).toBeNull();
      expect(descending.error).toBeNull();
      expect(ascending.data!.apiKeys).toHaveLength(3);
      expect(descending.data!.apiKeys).toHaveLength(3);
      if (metadata[0] === 3 && metadata[1] === "10") {
        expect(ascending.data!.apiKeys.map((row) => row.name)).toEqual([
          "boxed-0",
          "boxed-1",
          "boxed-2",
        ]);
      }
      const after = await snapshot(ctx);
      expect(after).toEqual(before);
      boxedPermutations.push({
        metadata,
        mutations,
        before,
        ascending: ctx.snapshot(ascending),
        descending: ctx.snapshot(descending),
        after,
      });
    }
    const cleared = await control(ctx, { action: "clear" });
    const issued = [];
    const issuedIds: string[] = [];
    const metadataSamples = [["10"], ["2"], null, [], { literal: "object" }, [[false, 3]]];
    for (let index = 0; index < 64; index++) {
      const created = await s.owner.apiKey.create({
        name: `mixed-${String(index).padStart(2, "0")}`,
        configId: "group-0",
        metadata: metadataSamples[index % metadataSamples.length],
        ...(index < metadataSamples.length && {
          fetchOptions: exactCreatedKey(ctx, "group-0", boxedIssued.length + index + 1),
        }),
      });
      expect(created.error).toBeNull();
      issued.push(ctx.snapshot(created));
      issuedIds.push(created.data!.id);
    }
    const before = await snapshot(ctx);
    const ascending = await s.owner.apiKey.list({
      query: { configId: "group-0", sortBy: "metadata" },
      fetchOptions: exactListBody(metadataOrderedRows(before, s.ownerId, issuedIds, "asc")),
    });
    expect(ascending.error).toBeNull();
    expect(ascending.data!.apiKeys).toHaveLength(64);
    const descending = await s.owner.apiKey.list({
      query: { configId: "group-0", sortBy: "metadata", sortDirection: "desc" },
      fetchOptions: exactListBody(metadataOrderedRows(before, s.ownerId, issuedIds, "desc")),
    });
    expect(descending.error).toBeNull();
    expect(descending.data!.apiKeys).toHaveLength(64);
    const after = await snapshot(ctx);
    expect(after).toEqual(before);
    const boxedLargeIssued = [];
    for (let index = 64; index < 257; index++) {
      const created = await s.owner.apiKey.create({
        name: `mixed-${String(index).padStart(3, "0")}`,
        configId: "group-0",
        metadata: { initial: "additional SDK-created row" },
      });
      expect(created.error).toBeNull();
      const issuedRow = ctx.snapshot(created);
      boxedLargeIssued.push(issuedRow);
      issuedIds.push(created.data!.id);
    }
    const boxedLargeMutations = [];
    // The permutations above exercise the cyclic Number/string comparisons.
    // Use string-coercible values for the large ordering so V8 and JSC have
    // the same comparator on every pair.
    const mixedValues = [["3"], "10", "2", null, { literal: "object" }, ["10"], ["2"]];
    let seed = 371;
    for (const id of issuedIds) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      boxedLargeMutations.push(
        await control(ctx, {
          action: "patch",
          keyId: id,
          patch: { metadata: mixedValues[seed % mixedValues.length] },
        }),
      );
    }
    const beforeBoxedLarge = await snapshot(ctx);
    const boxedLargeAscending = await s.owner.apiKey.list({
      query: { configId: "group-0", sortBy: "metadata" },
      fetchOptions: exactListBody(
        metadataOrderedRows(beforeBoxedLarge, s.ownerId, issuedIds, "asc"),
      ),
    });
    const boxedLargeDescending = await s.owner.apiKey.list({
      query: { configId: "group-0", sortBy: "metadata", sortDirection: "desc" },
      fetchOptions: exactListBody(
        metadataOrderedRows(beforeBoxedLarge, s.ownerId, issuedIds, "desc"),
      ),
    });
    expect(boxedLargeAscending.error).toBeNull();
    expect(boxedLargeDescending.error).toBeNull();
    expect(boxedLargeAscending.data!.apiKeys).toHaveLength(257);
    expect(boxedLargeDescending.data!.apiKeys).toHaveLength(257);
    const afterBoxedLarge = await snapshot(ctx);
    expect(afterBoxedLarge).toEqual(beforeBoxedLarge);
    return {
      signup: s.signup,
      other: s.other,
      boxedIssued: ctx.snapshot(boxedIssued),
      boxedPermutations,
      cleared,
      issued,
      before,
      ascending: ctx.snapshot(ascending),
      descending: ctx.snapshot(descending),
      after,
      boxedLargeIssued,
      boxedLargeMutations,
      beforeBoxedLarge,
      boxedLargeAscending: ctx.snapshot(boxedLargeAscending),
      boxedLargeDescending: ctx.snapshot(boxedLargeDescending),
      afterBoxedLarge,
    };
  },
);

compatScenario(
  "API key reads repair only the selected legacy database metadata and preserve timestamps",
  async (ctx) => {
    const s = await setup(ctx, "api-key-storage-fallback");
    const keys = new Map<string, { id: string; key: string }>();
    const legacy = { source: "legacy", date: "2025-01-02T03:04:05Z" };
    const normalized = { ...legacy, date: "2025-01-02T03:04:05.000Z" };
    const sdkMetadata = { ...normalized, date: new Date(normalized.date) };
    const raw = JSON.stringify(JSON.stringify(legacy));
    const malformed = JSON.stringify("invalid legacy JSON");
    for (const name of ["a-get", "b-list", "c-malformed", "d-update", "e-verify"]) {
      const issued = await s.owner.apiKey.create({ name });
      expect(issued.error).toBeNull();
      const key = issued.data!;
      keys.set(name, key);
      await control(ctx, {
        action: "patch",
        keyId: key.id,
        cache: false,
        database: true,
        patch: { metadata: name === "c-malformed" ? malformed : raw },
      });
    }
    await control(ctx, { action: "clear" });
    const metadataState = ({ database }: Awaited<ReturnType<typeof snapshot>>) => {
      return Object.fromEntries(
        [...keys].map(([name, key]) => {
          const row = database.find((entry) => entry.id === key.id)!;
          return [name, { metadata: row.metadataText, timestamp: row.updatedAt }];
        }),
      );
    };
    const read = async () => metadataState(await snapshot(ctx));
    const initial = await snapshot(ctx);
    const before = metadataState(initial);
    const getId = keys.get("a-get")!.id;
    const getRow = initial.database.find((row) => row.id === getId)!;
    const get = await s.owner.apiKey.get({
      query: { id: getId },
      fetchOptions: exactPublicBody(publicApiKey({ ...getRow, metadata: normalized })),
    });
    expect(get.error).toBeNull();
    expect(get.data!.metadata).toEqual(sdkMetadata);
    const afterGet = await read();
    expect(afterGet["a-get"]).toEqual({
      metadata: JSON.stringify(normalized),
      timestamp: before["a-get"]!.timestamp,
    });

    const list = await s.owner.apiKey.list({
      query: { sortBy: "name", offset: 1, limit: 1 },
      fetchOptions: exactListBody(
        [
          {
            ...initial.database.find((row) => row.id === keys.get("b-list")!.id)!,
            metadata: normalized,
          },
        ],
        { total: keys.size, offset: 1, limit: 1 },
      ),
    });
    expect(list.error).toBeNull();
    expect(list.data!.apiKeys.map(({ name, metadata }) => ({ name, metadata }))).toEqual([
      { name: "b-list", metadata: sdkMetadata },
    ]);
    await control(ctx, { action: "drain" });
    const afterList = await read();
    expect(afterList).toEqual({
      ...afterGet,
      "b-list": { metadata: JSON.stringify(normalized), timestamp: before["b-list"]!.timestamp },
    });

    const invalid = await s.owner.apiKey.get({ query: { id: keys.get("c-malformed")!.id } });
    expect(invalid.error).toBeNull();
    expect(invalid.data!.metadata).toBeNull();
    const updateId = keys.get("d-update")!.id;
    const update = await s.owner.apiKey.update({
      keyId: updateId,
      name: "updated",
      fetchOptions: exactUpdatedKey(async () =>
        (await snapshot(ctx)).database.find((row) => row.id === updateId)!,
      ),
    });
    expect(update.error).toBeNull();
    expect(update.data!.metadata).toEqual(sdkMetadata);
    const verified = await s.verify(keys.get("e-verify")!.key);
    expect(verified.body).toMatchObject({ valid: true, key: { metadata: normalized } });
    const after = await read();
    expect(after["c-malformed"]).toEqual({
      metadata: "null",
      timestamp: before["c-malformed"]!.timestamp,
    });
    const metadata = Object.fromEntries(
      Object.entries(after).map(([name, entry]) => [name, entry.metadata]),
    );
    expect(metadata).toEqual({
      "a-get": JSON.stringify(normalized),
      "b-list": JSON.stringify(normalized),
      "c-malformed": "null",
      "d-update": JSON.stringify(normalized),
      "e-verify": JSON.stringify(normalized),
    });
    return { metadata, selectedPage: list.data!.apiKeys.map((key) => key.name) };
  },
);

async function referenceControl(ctx: ScenarioContext, input: Data) {
  const response = await fetch(new URL("/__test/api-key-storage/control", ctx.baseURL), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(input),
  });
  expect(response.status).toBe(200);
  return (await response.json()) as { value?: string | null };
}

for (const profile of ["api-key-storage-custom", "api-key-storage-custom-fallback"] as const) {
  compatScenario(
    `api-key ${profile} lists cached reference indexes using JavaScript property and ID coercion`,
    async (ctx) => {
      const fixture = await setup(ctx, profile);
      const created = await fixture.owner.apiKey.create({ name: "indexed" });
      expect(created.error).toBeNull();
      const indexed = created.data!.id;
      const cases = [
        { raw: JSON.stringify([null, false, 42, [indexed], {}]), total: 1 },
        { raw: JSON.stringify({ 0: indexed, 1: "unused", length: "2" }), total: 1 },
        { raw: JSON.stringify({ 0: [indexed], length: 1 }), total: 1 },
        { raw: '"unused"', total: 0 },
        { raw: "null", total: null },
        { raw: '{"length":1.5}', total: null },
        { raw: "malformed JSON", total: fixture.fallback ? 1 : 0 },
        { raw: "{}", total: fixture.fallback ? 1 : 0 },
      ];
      const observed = [];
      for (const { raw, total } of cases) {
        await referenceControl(ctx, {
          action: "misindex",
          store: fixture.store,
          referenceId: fixture.ownerId,
          raw,
        });
        const listed = await fixture.owner.apiKey.list({ query: { configId: "default" } });
        if (total === null) {
          expect(listed.error?.status).toBe(500);
        } else {
          expect(listed.error).toBeNull();
          expect(listed.data?.total).toBe(total);
          expect(listed.data?.apiKeys.map(({ id }) => id)).toEqual(total ? [indexed] : []);
        }
        observed.push(ctx.snapshot(listed));
      }
      return observed;
    },
    ["GET /api-key/list"],
  );
}

compatScenario(
  "secondary API key writes preserve reference indexes across mixed values and invalid roots",
  async (ctx) => {
    const fixture = await setup(ctx, "api-key-storage-custom");
    const reference = { store: fixture.store, referenceId: fixture.ownerId };
    const original = await fixture.owner.apiKey.create({ name: "original" });
    expect(original.error).toBeNull();
    const id = original.data!.id;
    const set = (raw: string) => referenceControl(ctx, { action: "misindex", ...reference, raw });
    const read = async () => {
      const result = await referenceControl(ctx, { action: "reference-value", ...reference });
      expect(typeof result.value).toBe("string");
      return result.value!;
    };
    const mixed = [123, id, [id], null, true];
    await set(JSON.stringify(mixed));

    const added = await fixture.owner.apiKey.create({ name: "new" });
    expect(added.error).toBeNull();
    const newId = added.data!.id;
    expect(JSON.parse(await read())).toEqual([...mixed, newId]);

    const removed = await fixture.owner.apiKey.delete({ keyId: id });
    expect(removed.error).toBeNull();
    expect(JSON.parse(await read())).toEqual([123, [id], null, true, newId]);

    for (const raw of ["null", "true", "{}"]) {
      await set(raw);
      const failed = await fixture.owner.apiKey.create({ name: "invalid root" });
      expect(failed.error?.status).toBe(500);
      expect(await read()).toBe(raw);
    }

    await set('"unsupported"');
    const invalidDelete = await fixture.owner.apiKey.delete({ keyId: newId });
    expect(invalidDelete.error?.status).toBe(500);
    expect(await read()).toBe('"unsupported"');
    return [ctx.snapshot(added), ctx.snapshot(removed), ctx.snapshot(invalidDelete)];
  },
  ["POST /api-key/create", "POST /api-key/delete"],
);

for (const fails of [false, true]) {
  const title = fails
    ? "API key secondary reference lock releases after a failed writer"
    : "API key secondary reference locks serialize each owner independently";
  compatScenario(title, async (ctx) => {
    const s = await setup(ctx, "api-key-storage-custom");
    const referenceKey = `api-key:by-ref:${s.ownerId}`;
    await control(ctx, {
      action: "configure",
      store: s.store,
      holdOperation: "set-reference",
      holdKey: referenceKey,
    });
    let second: ReturnType<typeof s.owner.apiKey.create> | undefined;
    const first = s.owner.apiKey.create({ name: "first" });
    try {
      const barrier = await control(ctx, { action: "wait", count: 1, timeoutMs: 5000 });
      expect(barrier).toMatchObject({ entered: 1, pending: 1 });
      second = s.owner.apiKey.create({ name: "second" });
      await control(ctx, { action: "wait-for-key-index", store: s.store, name: "second" });

      const foreign = await s.foreign.apiKey.create({ name: "independent" });
      expect(foreign.error).toBeNull();
      const during = entries(await snapshot(ctx), s.store).filter(
        ({ namespace }) => namespace === "reference",
      );
      expect(during).toHaveLength(1);
      expect(during[0]!.value).toEqual([{ id: foreign.data!.id }]);
      if (fails) {
        await control(ctx, { action: "configure", store: s.store, failure: "set-reference" });
      }
    } finally {
      await control(ctx, { action: "release" });
      await Promise.allSettled(second ? [first, second] : [first]);
    }

    const admitted = await first;
    expect(admitted.error?.status ?? null).toBe(fails ? 500 : null);
    expect((await second!).error).toBeNull();

    const ownerList = await s.owner.apiKey.list({ query: { configId: "default" } });
    expect(ownerList.error).toBeNull();
    expect(ownerList.data!.apiKeys.map(({ name }) => name)).toEqual(
      fails ? ["second"] : ["first", "second"],
    );
    const foreignList = await s.foreign.apiKey.list({ query: { configId: "default" } });
    expect(foreignList.error).toBeNull();
    expect(foreignList.data!.apiKeys.map(({ name }) => name)).toEqual(["independent"]);
  });
}
