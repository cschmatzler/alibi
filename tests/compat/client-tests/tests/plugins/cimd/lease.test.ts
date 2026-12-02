import { setTimeout } from "node:timers/promises";

import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "CIMD releases expired fetch permits and only accepts a late document without a replacement",
  async (ctx) => {
    const mount = "/__test/profiles/cimd-lease/api/auth";
    const nonce = ctx.uniqueToken("lease");
    const first = `https://first-${nonce}.cimd-client.example/lease-hold`;
    const replaced = `https://replaced-${nonce}.cimd-client.example/lease-hold`;
    const joined = `https://joined-${nonce}.cimd-client.example/lease-hold`;
    const next = `https://next-${nonce}.cimd-client.example/lease-fresh`;
    const authorize = (clientId: string) => {
      const query = new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: "https://cimd-client.example/callback",
        scope: "openid",
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256",
      });
      const request = fetch(`${ctx.baseURL}${mount}/oauth2/authorize?${query}`, {
        redirect: "manual",
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(15_000),
      });
      // The held requests can reject while the waiter is still being observed.
      void request.catch(() => undefined);
      return request;
    };
    const accepted = async (response: Response, clientId: string) => {
      expect(response.status).toBe(200);
      const body = await response.json();
      expect(new URL(body.url, ctx.baseURL).searchParams.get("client_id")).toBe(clientId);
    };
    const control = async (endpoint: "discovery-state" | "release", clientId: string) => {
      const actor = endpoint === "discovery-state" ? ctx.actor("lease-state").fetch : fetch;
      const response = await actor(
        `${ctx.baseURL}/__test/cimd/${endpoint}?${new URLSearchParams({ clientId })}`,
        { method: endpoint === "release" ? "POST" : "GET" },
      );
      expect(response.status).toBe(200);
      return response.json();
    };
    const held = [first, replaced, joined];
    const inflight = new Map(held.map((id) => [id, authorize(id)]));
    let waiter: Promise<Response> | undefined;
    try {
      for (const id of held) {
        await expect
          .poll(async () => {
            const response = await fetch(
              `${ctx.baseURL}/__test/cimd/discovery-state?${new URLSearchParams({ clientId: id })}`,
            );
            return (await response.json()).policyWaiting;
          })
          .toBe(true);
      }
      waiter = authorize(joined);
      const blocked = await authorize(next);
      expect(blocked.status).toBe(429);
      expect(await blocked.json()).toEqual({
        error: "temporarily_unavailable",
        error_description: "global metadata fetch concurrency limit exceeded",
      });
      await setTimeout(10_100);
      await expect(waiter).resolves.toBeInstanceOf(Response);
      await accepted(await waiter, joined);
      await accepted(await authorize(next), next);
      await accepted(await authorize(replaced), replaced);
      for (const id of held) expect(await control("release", id)).toEqual({ released: true });
      await Promise.all(
        [...inflight].map(async ([id, response]) => {
          await accepted(await response, id);
        }),
      );
      for (const [id, count] of [
        [first, 1],
        [replaced, 2],
        [joined, 2],
      ] as const) {
        expect(await control("discovery-state", id)).toMatchObject({
          stored: true,
          policyWaiting: false,
          clientName: "Lease revision 1",
          requests: Array.from({ length: count }, () => ({ etag: null, redirect: "manual" })),
        });
      }
    } finally {
      await Promise.allSettled(held.map((id) => control("release", id)));
      await Promise.allSettled([...inflight.values(), waiter]);
    }
  },
  [],
  45_000,
);
