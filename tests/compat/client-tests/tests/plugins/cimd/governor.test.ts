import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

const path = "/__test/profiles/cimd-governor/api/auth/oauth2/authorize";
const redirect = "https://cimd-client.example/callback";
const emptyState = { stored: false, requests: [], events: [] };
const savedState = {
  stored: true,
  requests: [{ etag: null, redirect: "manual" }],
  events: ["created"],
};

compatScenario(
  "CIMD limits metadata fetch concurrency and rate without saving rejected clients",
  async (ctx) => {
    const nonce = ctx.uniqueToken("governor");
    const id = (origin: string, document: string) =>
      `https://${origin}-${nonce}.cimd-client.example/${document}`;
    const first = id("first", "hold");
    const firstOther = id("first", "other");
    const second = id("second", "hold-failure");
    const third = id("third", "client");
    const untouched = id("fourth", "client");
    const authorizeURL = (clientId: string) =>
      `${ctx.baseURL}${path}?${new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: redirect,
        scope: "openid",
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256",
      })}`;
    const control = async (endpoint: "discovery-state" | "release", clientId: string) => {
      const response = await fetch(
        `${ctx.baseURL}/__test/cimd/${endpoint}?${new URLSearchParams({ clientId })}`,
        {
          method: endpoint === "release" ? "POST" : "GET",
        },
      );
      expect(response.status).toBe(200);
      return response.json();
    };
    const start = (clientId: string) =>
      fetch(authorizeURL(clientId), {
        redirect: "manual",
        headers: { accept: "application/json" },
      });
    const accepted = async (response: Response, clientId: string) => {
      expect(response.status).toBe(200);
      const body = await response.json();
      expect(body).toMatchObject({ redirect: true, url: expect.any(String) });
      const target = new URL(body.url, ctx.baseURL);
      expect(target.pathname).toBe("/login");
      expect(target.searchParams.get("client_id")).toBe(clientId);
      expect(await control("discovery-state", clientId)).toEqual(savedState);
    };
    const actor = ctx.actor("governor-rejections");
    const blocked = (clientId: string, error_description: string) =>
      assertExactJsonModel({ error: "temporarily_unavailable", error_description }, async () => {
        const response = await actor.fetch(authorizeURL(clientId), {
          redirect: "manual",
          headers: { accept: "application/json" },
        });
        expect(response.status).toBe(429);
        return response;
      });
    const entered = (clientId: string) =>
      expect
        .poll(async () => (await control("discovery-state", clientId)).requests.length, {
          interval: 20,
          timeout: 4_000,
        })
        .toBe(1);

    const firstFlight = start(first);
    let secondFlight: Promise<Response> | undefined;
    try {
      await entered(first);
      await blocked(firstOther, "metadata fetch concurrency limit exceeded for client origin");
      expect(await control("discovery-state", firstOther)).toEqual(emptyState);
      secondFlight = start(second);
      await entered(second);
      await blocked(third, "global metadata fetch concurrency limit exceeded");
      expect(await control("discovery-state", third)).toEqual(emptyState);
      expect(await control("release", first)).toEqual({ released: true });
      expect(await control("release", second)).toEqual({ released: true });
      await accepted(await firstFlight, first);
      const failed = await secondFlight;
      expect(failed.status).toBe(400);
      expect(await failed.json()).toEqual({
        error: "invalid_client",
        error_description: "Metadata document fetch returned HTTP 503",
      });
      expect(await control("discovery-state", second)).toEqual({
        ...emptyState,
        requests: [{ etag: null, redirect: "manual" }],
      });
    } finally {
      await Promise.allSettled([control("release", first), control("release", second)]);
      await Promise.allSettled([firstFlight, secondFlight]);
    }
    await blocked(second, "metadata document fetch is within the per-client minimum interval");
    expect(await control("discovery-state", second)).toEqual({
      ...emptyState,
      requests: [{ etag: null, redirect: "manual" }],
    });
    await accepted(await start(firstOther), firstOther);
    const overOrigin = id("first", "over-rate");
    await blocked(overOrigin, "metadata fetch rate limit exceeded for client origin");
    expect(await control("discovery-state", overOrigin)).toEqual(emptyState);
    await accepted(await start(third), third);
    await blocked(untouched, "global metadata fetch rate limit exceeded");
    expect(await control("discovery-state", untouched)).toEqual(emptyState);
  },
);
