import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const pinnedDiscovery = await selectedPinnedTests(
  "packages/scim/src/discovery.test.ts",
  "1428d64b29a326bd929e51927f0c007b1774145a33d9625bbb916c3e631afce0",
  "SCIM discovery",
);

compatScenario("pinned SCIM discovery assertions use the server API", async (ctx) => {
  const { fetch } = ctx.actor("pinned-scim-discovery");
  const call = (api: string) => async (options?: { params: Record<string, string> }) => {
    const response = await fetch(`${ctx.baseURL}/__test/server-api/scim?operation=discovery-sdk`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ api, params: options?.params, mode: "response" }),
    });
    expect(response.headers.get("x-better-auth-scim-response")).toBe("1");
    const body = await response.json();
    if (!response.ok) throw Object.assign(new Error(`SCIM returned ${response.status}`), { body });
    return body;
  };
  const api = {
    async getSCIMServiceProviderConfig() {
      const config = await call("getSCIMServiceProviderConfig")();
      const path = "/api/auth/scim/v2/ServiceProviderConfig";
      expect(config.meta.location).toBe(`${ctx.baseURL}/__test/profiles/scim${path}`);
      // The pinned fixture exposes the default origin and base path.
      return { ...config, meta: { ...config.meta, location: `http://localhost:3000${path}` } };
    },
    getSCIMResourceTypes: call("getSCIMResourceTypes"),
    getSCIMSchemas: call("getSCIMSchemas"),
    getSCIMResourceType: call("getSCIMResourceType"),
    getSCIMSchema: call("getSCIMSchema"),
  };
  await replayPinnedTests(pinnedDiscovery, { expect, createDiscoveryTestAuth: () => ({ api }) });
});

compatScenario(
  "SCIM discovery SDK preserves logical marker headers and JSON responses across all operations",
  async (ctx) => {
    const core = "urn:ietf:params:scim:schemas:core:2.0:User";
    const cases: [string, Record<string, string> | undefined][] = [
      ["getSCIMServiceProviderConfig", undefined],
      ["getSCIMResourceTypes", undefined],
      ["getSCIMSchemas", undefined],
      ["getSCIMResourceType", { resourceTypeId: "User" }],
      ["getSCIMSchema", { schemaId: core }],
    ];
    const results = [];
    for (const [api, params] of cases) {
      const headers = await ctx.rawRequest({
        path: "/__test/server-api/scim?operation=discovery-sdk",
        method: "POST",
        json: { api, params, mode: "headers" },
      });
      expect(headers.status).toBe(200);
      expect((headers.body as any).headers).toEqual({ "x-better-auth-scim-response": "1" });
      const response = await ctx
        .actor("sdk-response")
        .fetch(`${ctx.baseURL}/__test/server-api/scim?operation=discovery-sdk`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ api, params, mode: "response" }),
        });
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("application/json");
      expect(response.headers.get("x-better-auth-scim-response")).toBe("1");
      const body = await response.json();
      expect(body).toEqual((headers.body as any).response);
      const resource =
        api === "getSCIMServiceProviderConfig"
          ? "ServiceProviderConfig"
          : api === "getSCIMResourceTypes"
            ? "ResourceTypes"
            : api === "getSCIMSchemas"
              ? "Schemas"
              : api === "getSCIMResourceType"
                ? `ResourceTypes/${params!.resourceTypeId}`
                : `Schemas/${encodeURIComponent(params!.schemaId!)}`;
      // Capture the complete logical endpoint result before reading the HTTP route.
      await assertExactJsonModel(body, async () => {
        const http = await ctx
          .actor("http-discovery")
          .fetch(`${ctx.baseURL}/__test/profiles/scim/api/auth/scim/v2/${resource}`);
        expect(http.status).toBe(200);
        expect(http.headers.get("content-type")).toBe("application/scim+json");
        expect(http.headers.has("x-better-auth-scim-response")).toBe(false);
        return http;
      });
      results.push({ api, headers, body });
    }
    for (const [api, params] of [
      ["getSCIMSchema", { schemaId: "unknown" }],
      ["getSCIMResourceType", { resourceTypeId: "unknown" }],
    ] as const) {
      const response = await ctx
        .actor("sdk-errors")
        .fetch(`${ctx.baseURL}/__test/server-api/scim?operation=discovery-sdk`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ api, params, mode: "response" }),
        });
      expect(response.status).toBe(404);
      expect(response.headers.get("content-type")).toBe("application/json");
      expect(response.headers.get("x-better-auth-scim-response")).toBe("1");
      const body = await response.json();
      expect(body).toMatchObject({
        schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
        status: "404",
      });
      results.push({ api, body });
    }
    return ctx.snapshot({ results });
  },
  [
    "GET /scim/v2/ServiceProviderConfig",
    "GET /scim/v2/ResourceTypes",
    "GET /scim/v2/Schemas",
    "GET /scim/v2/ResourceTypes/{}",
    "GET /scim/v2/Schemas/{}",
  ],
);
