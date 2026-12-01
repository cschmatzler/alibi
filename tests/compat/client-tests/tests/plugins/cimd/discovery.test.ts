import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

const provider = "/__test/profiles/cimd/api/auth";
const redirect = "https://cimd-client.example/callback";

compatScenario("CIMD applies metadata fetch policy and the declared size limit", async (ctx) => {
  const origin = `https://${ctx.uniqueToken("policy")}.cimd-client.example`;
  const fetchRequest = ctx.actor("cimd-fetch-policy").fetch;
  for (const [kind, message] of [
    ["length-equal", null],
    ["length-large", "Metadata document exceeds 5KB size limit"],
    ["length-negative", null],
    ["policy-denied", "client_id URL is not permitted by the server's fetch policy"],
  ] as const) {
    const clientId = `${origin}/${kind}`;
    const query = new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirect,
      scope: "openid",
      code_challenge: "a".repeat(43),
      code_challenge_method: "S256",
    });
    const response = await fetchRequest(`${ctx.baseURL}${provider}/oauth2/authorize?${query}`, {
      redirect: "manual",
      headers: { accept: "application/json" },
    });
    expect(response.status).toBe(message ? 400 : 200);
    const body = await response.json();
    if (message) {
      expect(body).toEqual({ error: "invalid_client", error_description: message });
    } else {
      expect(body.redirect).toBe(true);
      const location = new URL(body.url, ctx.baseURL);
      expect(location.pathname).toBe("/login");
      expect(location.searchParams.get("client_id")).toBe(clientId);
    }
    const state = await fetchRequest(
      `${ctx.baseURL}/__test/cimd/discovery-state?clientId=${encodeURIComponent(clientId)}`,
    );
    expect(state.status).toBe(200);
    expect(await state.json()).toEqual({
      stored: message === null,
      events: message ? [] : ["created"],
      requests: kind === "policy-denied" ? [] : [{ etag: null, redirect: "manual" }],
    });
  }
});

compatScenario(
  "CIMD discovers clients and coalesces, revalidates and retires cached metadata",
  async (ctx) => {
    const nonce = crypto.randomUUID();
    // The pinned resolver applies its fetch quota per origin across calls.
    const id = (kind: string) => `https://${nonce}.cimd-client.example/${kind}`;
    const fetchState = ctx.actor("cimd-discovery").fetch;
    const state = async (kind: string) => {
      const res = await fetchState(
        `${ctx.baseURL}/__test/cimd/discovery-state?clientId=${encodeURIComponent(id(kind))}`,
      );
      expect(res.status).toBe(200);
      return (await res.json()) as {
        stored: boolean;
        requests: { etag: string | null; redirect: string }[];
        events: string[];
      };
    };
    const authorize = async (kind: string) => {
      const params = new URLSearchParams({
        response_type: "code",
        client_id: id(kind),
        redirect_uri: redirect,
        scope: "openid",
        state: `fixture-${kind}`,
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256",
      });
      const response = await fetch(`${ctx.baseURL}${provider}/oauth2/authorize?${params}`, {
        redirect: "manual",
        headers: { accept: "application/json" },
      });
      const body: unknown = await response.json();
      if (response.status !== 200) return { status: response.status, body };
      expect(body).toMatchObject({ redirect: true, url: expect.any(String) });
      const location = new URL((body as { url: string }).url, ctx.baseURL);
      expect(location.searchParams.get("client_id")).toBe(id(kind));
      expect(location.searchParams.get("state")).toBe(`fixture-${kind}`);
      expect(location.searchParams.get("redirect_uri")).toBe(redirect);
      expect(location.searchParams.get("code_challenge")).toBe("a".repeat(43));
      return { status: response.status, location: location.pathname };
    };

    const login = { status: 200, location: "/login" };
    expect(await Promise.all([authorize("cached"), authorize("cached")])).toEqual([login, login]);
    expect(await authorize("cached")).toEqual(login);
    const cached = await state("cached");
    expect(cached).toEqual({
      stored: true,
      requests: [{ etag: null, redirect: "manual" }],
      events: ["created"],
    });

    expect(await authorize("revalidated")).toEqual(login);
    expect(await authorize("revalidated")).toEqual(login);
    const revalidated = await state("revalidated");
    expect(revalidated).toEqual({
      stored: true,
      requests: [
        { etag: null, redirect: "manual" },
        { etag: '"cimd-revision"', redirect: "manual" },
      ],
      events: ["created", "refreshed"],
    });

    expect(await authorize("transient")).toEqual(login);
    expect(await authorize("transient")).toEqual(login);
    expect(await authorize("transient")).toEqual(login);
    const transient = await state("transient");
    expect(transient.requests).toHaveLength(2);
    expect(transient.events).toEqual(["created"]);
    expect(transient.stored).toBe(true);

    const invalidAuthority = {
      status: 400,
      body: {
        error: "invalid_client",
        error_description:
          'client_id "https://wrong.example/client" does not match the metadata document URL',
      },
    };
    expect(await authorize("invalid")).toEqual(invalidAuthority);
    const invalid = await state("invalid");
    expect(invalid.stored).toBe(false);
    expect(invalid.events).toEqual([]);
    expect(await authorize("terminal")).toEqual(login);
    expect(await authorize("terminal")).toEqual(invalidAuthority);
    expect(await authorize("terminal")).toEqual({
      status: 400,
      body: {
        error: "invalid_client",
        error_description: "Metadata document fetch returned HTTP 503",
      },
    });
    const terminal = await state("terminal");
    expect(terminal.stored).toBe(true);
    expect(terminal.events).toEqual(["created"]);
    return { cached, revalidated, transient, invalid, terminal };
  },
);
