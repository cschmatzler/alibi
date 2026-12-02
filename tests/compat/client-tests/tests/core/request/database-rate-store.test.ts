import { setTimeout } from "node:timers/promises";

import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "database rate-limit buckets use the auth instance's custom, UUID, or serial ID strategy",
  async (ctx) => {
    const observed = [];
    for (const [index, mode] of (["custom", "uuid", "serial"] as const).entries()) {
      const profile = `rate-limit-database-${mode}-id` as const;
      const firstIp = `198.51.100.${242 + index * 2}`;
      const secondIp = `198.51.100.${243 + index * 2}`;
      const { fetch } = ctx.actor(mode, profile);
      async function send(ip: string) {
        const response = await fetch(`${ctx.baseURL}${authProfilePath(profile)}/get-session`, {
          headers: { "x-forwarded-for": ip },
        });
        return response.status;
      }
      const statePath = `/__test/rate-database-state?mode=${mode}`;
      async function rows() {
        const response = await ctx.rawRequest({ path: statePath });
        expect(response.status).toBe(200);
        const rows = response.body as { id: string; key: string; count: number }[];
        return rows.filter(
          ({ key }) => key.startsWith(`${firstIp}|`) || key.startsWith(`${secondIp}|`),
        );
      }
      expect(await send(firstIp)).toBe(200);
      const first = (await rows()).find(({ key }) => key.startsWith(`${firstIp}|`))!;
      expect(first.count).toBe(1);
      expect(await send(firstIp)).toBe(200);
      expect(await send(firstIp)).toBe(429);
      expect(await send(secondIp)).toBe(200);
      const after = await rows();
      expect(after).toHaveLength(2);
      const [updated, second] = after;
      expect(updated).toMatchObject({ id: first.id, count: 2 });
      expect(second).toMatchObject({ count: 1 });
      expect(second!.id).not.toBe(first.id);
      if (mode === "custom") {
        expect([first.id, second!.id]).toEqual(["configured-quota-1", "configured-quota-2"]);
      } else if (mode === "serial") {
        expect(first.id).toMatch(/^[1-9][0-9]*$/);
        expect(Number(second!.id)).toBe(Number(first.id) + 1);
      } else {
        const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
        expect(first.id).toMatch(uuid);
        expect(second!.id).toMatch(uuid);
      }
      observed.push({ mode, first: updated!.count, second: second!.count });
    }
    return observed;
  },
  ["GET /get-session"],
);

compatScenario(
  "database limiter shares quota across auth instances and resets persisted bucket",
  async (ctx) => {
    const ip = "198.51.100.232";
    const request = async (
      profile: "rate-limit-database-first" | "rate-limit-database-second",
      clientIp = ip,
    ) => {
      const response = await ctx
        .actor(profile, profile)
        .fetch(ctx.baseURL + authProfilePath(profile) + "/get-session", {
          headers: { "x-forwarded-for": clientIp },
        });
      return {
        status: response.status,
        body: await response.json(),
        retry: response.headers.get("x-retry-after"),
        cookies: response.headers.getSetCookie(),
      };
    };
    const read = async () =>
      (await ctx.rawRequest({ path: "/__test/rate-database-state" })).body as any[];
    const initial = Date.now();
    const first = await request("rate-limit-database-first");
    const second = await request("rate-limit-database-second");
    expect(first).toEqual({ status: 200, body: null, retry: null, cookies: [] });
    expect(second).toEqual(first);
    const before = await read();
    const bucket = before.find((row) => row.key.includes(ip));
    expect(bucket).toBeDefined();
    expect(bucket.id).toMatch(/^[a-zA-Z0-9]{32}$/);
    expect(bucket.count).toBe(2);
    expect(bucket.lastRequest).toBeGreaterThanOrEqual(initial);
    expect(bucket.lastRequest).toBeLessThanOrEqual(Date.now());
    const denied = await request("rate-limit-database-first");
    expect(denied).toEqual({
      status: 429,
      body: { message: "Too many requests. Please try again later." },
      retry: "1",
      cookies: [],
    });
    expect(await read()).toEqual(before);
    const independent = await request("rate-limit-database-second", "198.51.100.233");
    expect(independent).toEqual(first);
    await setTimeout(1200);
    const resumed = await request("rate-limit-database-second");
    expect(resumed).toEqual(first);
    const after = await read();
    const renewed = after.find((row) => row.key === bucket.key);
    expect(renewed.id).toBe(bucket.id);
    expect(renewed.count).toBe(1);
    expect(renewed.lastRequest).toBeGreaterThan(bucket.lastRequest);
    const outage = await ctx.rawRequest({
      path: "/__test/rate-database-control",
      method: "POST",
      json: { action: "disable" },
    });
    expect(outage.body).toEqual({ status: true });
    let failure;
    try {
      const response = await ctx
        .actor("outage", "rate-limit-database-first")
        .fetch(ctx.baseURL + authProfilePath("rate-limit-database-first") + "/get-session", {
          headers: { "x-forwarded-for": "198.51.100.234" },
        });
      expect(response.status).toBe(500);
      expect(response.headers.getSetCookie()).toEqual([]);
      failure = {
        status: response.status,
        body: await response.text(),
        contentType: response.headers.get("content-type"),
        cookies: response.headers.getSetCookie(),
      };
    } finally {
      expect(
        (
          await ctx.rawRequest({
            path: "/__test/rate-database-control",
            method: "POST",
            json: { action: "restore" },
          })
        ).body,
      ).toEqual({ status: true });
    }
    expect(await read()).toEqual(after);
    const recovered = await request("rate-limit-database-first", "198.51.100.234");
    expect(recovered).toEqual(first);
    const project = (rows: any[]) =>
      rows.map(({ key, count, lastRequest }) => ({
        key,
        count,
        lastRequest: new Date(lastRequest).toISOString(),
      }));
    return {
      first,
      second,
      denied,
      independent,
      resumed,
      failure,
      recovered,
      before: project(before),
      after: project(after),
    };
  },
  ["GET /get-session"],
  30_000,
  {
    oracle: {
      collapsedFixtureErrors:
        "The scenario deliberately retires the backing rate_limit table, then verifies unchanged quota after restoration, masked body and headers, and successful recovery.",
    },
  },
);

compatScenario(
  "database quota pruning runs after a window reset and preserves newer buckets",
  async (ctx) => {
    const profile = "rate-limit-database-first";
    const trigger = "198.51.100.238";
    const newClient = "198.51.100.239";
    const getSessionKey = (ip: string) => `${ip}|/get-session`;
    const rows = [
      { key: getSessionKey(trigger), count: 2, ageMs: 5_000 },
      { key: "198.51.100.240|/older-bucket", count: 10, ageMs: 300_000 },
      { key: "198.51.100.241|/ok", count: 10, ageMs: 90_000 },
    ];
    const seeded = await ctx.rawRequest({
      path: "/__test/rate-database-control",
      method: "POST",
      json: { action: "seed", rows },
    });
    expect(seeded.body).toEqual({ status: true });

    const request = async (ip: string) => {
      const response = await ctx
        .actor("database-pruning", profile)
        .fetch(ctx.baseURL + authProfilePath(profile) + "/get-session", {
          headers: { "x-forwarded-for": ip },
        });
      expect(response.status).toBe(200);
      expect(await response.json()).toBeNull();
    };
    const read = async () => {
      const response = await ctx.rawRequest({ path: "/__test/rate-database-state" });
      expect(response.status).toBe(200);
      return Object.fromEntries(
        (response.body as { key: string; count: number }[]).map(({ key, count }) => [key, count]),
      );
    };

    await request(newClient);
    const beforeReset = await read();
    expect(beforeReset).toMatchObject({
      [rows[0]!.key]: 2,
      [rows[1]!.key]: 10,
      [rows[2]!.key]: 10,
      [getSessionKey(newClient)]: 1,
    });
    await request(trigger);
    const afterReset = await read();
    expect(afterReset).toMatchObject({
      [getSessionKey(trigger)]: 1,
      [getSessionKey(newClient)]: 1,
      [rows[2]!.key]: 10,
    });
    expect(afterReset[rows[1]!.key]).toBeUndefined();
    return { beforeReset, afterReset };
  },
  ["GET /get-session"],
);
