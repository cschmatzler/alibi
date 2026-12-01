import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "MCP publishes protected resource metadata at the root and resource alias",
  async (ctx) => {
    const path = "/.well-known/oauth-protected-resource";
    const fetch = ctx.actor("mcp-discovery").fetch;
    const results = [];
    for (const url of [path, `${path}/mcp`]) {
      const response = await fetch(`${ctx.baseURL}${url}`);
      expect(response.status).toBe(200);
      const text = await response.text();
      expect(text).not.toBe("");
      const body: unknown = JSON.parse(text);
      expect(body).toEqual({
        resource: "https://mcp.fixture.test/mcp/",
        authorization_servers: ["https://issuer.fixture.test/mcp"],
        bearer_methods_supported: ["header"],
        dpop_signing_alg_values_supported: ["EdDSA", "ES256", "ES512", "PS256", "RS256"],
        dpop_bound_access_tokens_required: true,
        scopes_supported: ["mcp:read"],
      });
      const cache = response.headers.get("cache-control");
      expect(cache).toBe("public, max-age=15, stale-while-revalidate=15, stale-if-error=86400");
      const head = await fetch(`${ctx.baseURL}${url}`, { method: "HEAD" });
      expect(head.status).toBe(200);
      expect(await head.text()).toBe("");
      expect(head.headers.get("content-type")).toBe("application/json");
      expect(head.headers.get("cache-control")).toBe(cache);
      const post = await fetch(`${ctx.baseURL}${url}`, { method: "POST" });
      expect(post.status).toBe(405);
      expect(post.headers.get("allow")).toBe("GET, HEAD");
      expect(await post.text()).toBe("");
      results.push({ body, cache, allow: post.headers.get("allow") });
    }
    return results;
  },
);
