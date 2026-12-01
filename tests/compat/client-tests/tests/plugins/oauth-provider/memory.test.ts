import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "OAuth memory token storage allows an access row after its parent is gone",
  async (ctx) => {
    const result = await ctx.rawRequest({ path: "/__test/oauth-memory/access-rows" });
    expect(result.status).toBe(200);
    expect(result.body).toEqual({
      parentAbsent: true,
      childRefreshId: "removed-parent",
      beforeCleanup: true,
      afterCleanup: false,
    });
    return result.body;
  },
);

compatScenario(
  "OAuth memory clients retain credentials and remain isolated by owner",
  async (ctx) => {
    const owner = ctx.actor("owner", "oauth-memory");
    const stranger = ctx.actor("stranger", "oauth-memory");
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

    const call = (actor: typeof owner, path: string, body?: unknown) =>
      actor.fetch(
        `${ctx.baseURL}/api/auth/oauth2/${path}`,
        body === undefined
          ? undefined
          : {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(body),
            },
      );

    const redirect_uris = ["https://client.example.com/callback"];
    const createdResponse = await call(owner, "register", {
      client_name: "Memory client",
      redirect_uris,
      token_endpoint_auth_method: "client_secret_post",
    });
    expect(createdResponse.status).toBe(201);
    const created = await createdResponse.json();
    const { client_id, client_secret } = created;
    expect(client_id).toMatch(/^[a-zA-Z]{32}$/);
    expect(client_secret).toMatch(/^[a-zA-Z]{32}$/);
    const listed = await call(owner, "get-clients");
    expect(listed.status).toBe(200);
    const first = await listed.json();
    expect(first).toHaveLength(1);
    expect(first[0]).toMatchObject({ client_id, client_name: "Memory client", redirect_uris });
    expect(first[0]).not.toHaveProperty("client_secret");
    const otherClients = await call(stranger, "get-clients");
    expect(otherClients.status).toBe(200);
    expect(await otherClients.json()).toEqual([]);
    const denied = await call(stranger, "delete-client", { client_id });
    expect(denied.status).toBe(401);

    const updated = await call(owner, "update-client", {
      client_id,
      update: { client_name: "Renamed memory client" },
    });
    expect(updated.status).toBe(200);
    const client = await updated.json();
    expect(client).toMatchObject({
      client_id,
      client_name: "Renamed memory client",
      redirect_uris,
    });
    expect(client).not.toHaveProperty("client_secret");

    const rotated = await call(owner, "client/rotate-secret", { client_id });
    expect(rotated.status).toBe(200);
    const replacement = await rotated.json();
    expect(replacement.client_secret).toMatch(/^[a-zA-Z]{32}$/);
    expect(replacement.client_secret).not.toBe(client_secret);
    expect(replacement.redirect_uris).toEqual(redirect_uris);

    const deleted = await call(owner, "delete-client", { client_id });
    expect(deleted.status).toBe(200);
    expect(await deleted.text()).toBe("");
    const final = await call(owner, "get-clients");
    expect(final.status).toBe(200);
    expect(await final.json()).toEqual([]);
    return { before: first[0].client_name, after: client.client_name, redirect_uris };
  },
  [
    "POST /oauth2/register",
    "GET /oauth2/get-clients",
    "POST /oauth2/update-client",
    "POST /oauth2/client/rotate-secret",
    "POST /oauth2/delete-client",
  ],
);
