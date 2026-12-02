import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "SSO in memory registers reads updates and deletes owned providers",
  async (ctx) => {
    const profile = "sso-memory";
    const owner = ctx.actor("owner", profile);
    const stranger = ctx.actor("stranger", profile);
    for (const [label, actor] of [
      ["owner", owner],
      ["stranger", stranger],
    ] as const) {
      const result = await actor.client.signUp.email({
        email: ctx.uniqueEmail(label),
        name: label,
        password: "password123",
      });
      expect(result.error).toBeNull();
    }

    const providerId = ctx.uniqueToken("enterprise");
    const call = async (actor: typeof owner, endpoint: string, body?: Record<string, unknown>) => {
      const response = await actor.fetch(
        `${ctx.baseURL}/api/auth/sso/${endpoint}`,
        body && {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        },
      );
      return { status: response.status, body: await response.json() };
    };
    const created = await call(owner, "register", {
      providerId,
      issuer: "https://idp.example.com",
      domain: "company.example",
      oidcConfig: {
        clientId: "enterprise-client",
        clientSecret: "fixture-secret",
        skipDiscovery: true,
      },
    });
    expect(created).toMatchObject({ status: 200, body: { providerId, domain: "company.example" } });
    expect(created.body).not.toHaveProperty("organizationId");
    const redirectPath = `/__test/profiles/${profile}/api/auth/sso/callback/${providerId}`;
    expect(created.body.redirectURI).toBe(new URL(redirectPath, ctx.baseURL).href);
    const query = `get-provider?providerId=${encodeURIComponent(providerId)}`;
    const fetched = await call(owner, query);
    expect(fetched).toMatchObject({ status: 200, body: { providerId, domain: "company.example" } });
    const denied = await call(stranger, "update-provider", {
      providerId,
      domain: "denied.example",
    });
    expect(denied.status).toBe(403);
    const updated = await call(owner, "update-provider", { providerId, domain: "updated.example" });
    expect(updated).toMatchObject({ status: 200, body: { providerId, domain: "updated.example" } });
    const listed = await call(owner, "providers");
    expect(listed).toMatchObject({ status: 200, body: { providers: [updated.body] } });
    const removed = await call(owner, "delete-provider", { providerId });
    expect(removed).toEqual({ status: 200, body: { success: true } });
    const final = await call(owner, "providers");
    expect(final).toEqual({ status: 200, body: { providers: [] } });
    return {
      created: { ...created, body: { ...created.body, redirectURI: redirectPath } },
      fetched,
      denied,
      updated,
      listed,
      removed,
      final,
    };
  },
  ["POST /sso/register", "POST /sso/update-provider", "POST /sso/delete-provider"],
);
