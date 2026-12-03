import { expect, vi } from "vitest";

import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const provider = "/__test/profiles/cimd/api/auth";
const redirect = "https://cimd-client.example/callback";
const revision = '"first-revision"';
const lastModified = "Tue, 02 Jan 2024 00:00:00 GMT";

type CacheReply = { status?: number; headers: Record<string, string> };

function authorizationURL(baseURL: string, clientId: string, mount = provider) {
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirect,
    scope: "openid",
    code_challenge: "a".repeat(43),
    code_challenge_method: "S256",
  });
  return `${baseURL}${mount}/oauth2/authorize?${query}`;
}

function freshnessClient(baseURL: string, origin: string, replies: CacheReply[], mount = provider) {
  const plan = Buffer.from(JSON.stringify(replies)).toString("base64url");
  const id = `${origin}/freshness/${plan}`;
  return {
    id,
    authorize: () =>
      fetch(authorizationURL(baseURL, id, mount), {
        redirect: "manual",
        headers: { accept: "application/json" },
      }),
    state: `${baseURL}/__test/cimd/discovery-state?clientId=${encodeURIComponent(id)}`,
  };
}

const pinnedCacheCases = await selectedPinnedTests(
  "packages/cimd/src/cache.test.ts",
  "e16620868f06e56b979877f20e883a6044b7541090c6d1d200555af9bee7c62d",
  "CIMD HTTP metadata cache",
  [
    "honors Expires freshness",
    "does not cache a no-store response",
    "evicts the least-recently-used entry at the configured bound",
    "rejects a 304 without a validated cache entry",
  ],
);

async function replayPinnedCacheCases(ctx: ScenarioContext, origin: string, mount: string) {
  type Responder = (clientId: string, init?: RequestInit) => Promise<Response>;
  type ObservedState = {
    stored: boolean;
    requests: { etag: string | null; lastModified: string | null }[];
  };
  const fetchState = async (probe: ReturnType<typeof freshnessClient>) => {
    const response = await fetch(probe.state);
    expect(response.status).toBe(200);
    return (await response.json()) as ObservedState;
  };
  for (const test of pinnedCacheCases) {
    const responders = new Map<string, Responder>();
    const registered = new Map<
      string,
      {
        probe: ReturnType<typeof freshnessClient>;
        reply: CacheReply;
        seen: number;
      }
    >();
    const metadataFetch = vi.fn();
    const plannedReply = async (clientId: string, headers?: Headers) => {
      const responder = responders.get(clientId);
      if (!responder) throw new Error(`The pinned case has no metadata responder for ${clientId}`);
      const reply = await responder(clientId, { headers });
      return {
        status: reply.status === 200 ? undefined : reply.status,
        headers: Object.fromEntries(reply.headers),
      };
    };
    await replayPinnedTests([test], {
      expect,
      responders,
      metadataFetch,
      jsonMetadataResponse: (_clientId: string, headers: Record<string, string>) =>
        new Response(null, { headers }),
      async authorize(clientId: string) {
        let registration = registered.get(clientId);
        if (!registration) {
          const reply = await plannedReply(clientId);
          const probe = freshnessClient(
            ctx.baseURL,
            origin,
            [
              {
                ...reply,
                headers: { ...reply.headers, "x-fixture-client": clientId },
              },
            ],
            mount,
          );
          registration = { probe, reply, seen: 0 };
          registered.set(clientId, registration);
        }
        const response = await registration.probe.authorize();
        if (registration.reply.status === undefined) {
          expect(response.status, test.name).toBe(200);
        }
        const { requests } = await fetchState(registration.probe);
        for (const request of requests.slice(registration.seen)) {
          const headers = new Headers();
          if (request.etag !== null) headers.set("if-none-match", request.etag);
          if (request.lastModified !== null) headers.set("if-modified-since", request.lastModified);
          expect(await plannedReply(clientId, headers)).toEqual(registration.reply);
          metadataFetch();
        }
        registration.seen = requests.length;
        return response;
      },
      instance: {
        auth: {
          $context: {
            adapter: {
              async findOne({
                model,
                where,
              }: {
                model: string;
                where: { field: string; value: string }[];
              }) {
                expect(model).toBe("oauthClient");
                expect(where[0]?.field).toBe("clientId");
                const clientId = where[0]!.value;
                const registration = registered.get(clientId);
                if (!registration) throw new Error(`No fixture client for ${clientId}`);
                return (await fetchState(registration.probe)).stored ? { clientId } : null;
              },
            },
          },
        },
      },
    });
  }
}

const sentValidators = (etag: string | null, modified: string | null = null) => ({
  etag,
  lastModified: modified,
  redirect: "manual",
});

compatScenario(
  "CIMD evicts the least recently used document and bounds origin state",
  async (ctx) => {
    const mount = "/__test/profiles/cimd-bounded/api/auth";
    const origin = `https://${ctx.uniqueToken("bounded")}.cimd-client.example`;
    const client = (name: string, at = origin) =>
      freshnessClient(
        ctx.baseURL,
        at,
        [{ headers: { etag: `"${name}"`, "cache-control": "max-age=300" } }],
        mount,
      );
    const first = client("first");
    const second = client("second");
    const third = client("third");
    const otherOrigin = client(
      "other",
      `https://other-${ctx.uniqueToken("bounded")}.cimd-client.example`,
    );
    const refused = client(
      "refused",
      `https://refused-${ctx.uniqueToken("bounded")}.cimd-client.example`,
    );
    for (const visit of [first, second, first, third, second, otherOrigin]) {
      const response = await visit.authorize();
      expect(response.status).toBe(200);
      const body = await response.json();
      expect(new URL(body.url, ctx.baseURL).searchParams.get("client_id")).toBe(visit.id);
    }
    const response = await refused.authorize();
    expect(response.status).toBe(429);
    expect(await response.json()).toEqual({
      error: "temporarily_unavailable",
      error_description: "metadata fetch origin state is at capacity",
    });
    const state = async (probe: typeof first) => {
      const response = await ctx.actor().fetch(probe.state);
      expect(response.status).toBe(200);
      return response.json();
    };
    expect(await state(first)).toEqual({
      stored: true,
      requests: [sentValidators(null)],
      events: ["created"],
    });
    expect(await state(second)).toEqual({
      stored: true,
      requests: [sentValidators(null), sentValidators(null)],
      events: ["created", "refreshed"],
    });
    expect(await state(refused)).toEqual({ stored: false, requests: [], events: [] });
    await replayPinnedCacheCases(ctx, origin, mount);
  },
);

compatScenario("CIMD computes freshness from cache directives, age and HTTP dates", async (ctx) => {
  const nonce = ctx.uniqueToken("freshness");
  type FreshnessCase = [string, Record<string, string>, (string | null)[]];
  const cases: FreshnessCase[] = [
    ["implicit lifetime", {}, [null]],
    ["quoted lifetime", { "cache-control": 'max-age="300"' }, [null]],
    ["extra quotes", { "cache-control": 'max-age=""300""' }, [null, revision]],
    ["duplicates", { "cache-control": "max-age=300, MAX-AGE=300" }, [null, revision]],
    ["shared override", { "cache-control": "max-age=0, s-maxage=300" }, [null]],
    [
      "invalid shared override",
      { "cache-control": "max-age=300, s-maxage=true" },
      [null, revision],
    ],
    [
      "invalid private ignored",
      { "cache-control": "max-age=bad, max-age=0, s-maxage=300" },
      [null],
    ],
    ["duplicate shared", { "cache-control": "s-maxage=300, s-maxage=300" }, [null, revision]],
    ["any vary field", { vary: "Accept-Encoding, *" }, [null, null]],
    ["named vary fields", { vary: "Accept-Encoding, Accept" }, [null]],
    ["private", { "cache-control": "private, max-age=300" }, [null, null]],
    ["no-store", { "cache-control": "no-store, max-age=300" }, [null, null]],
    ["no-cache", { "cache-control": "no-cache, max-age=300" }, [null, revision]],
    ["age equals lifetime", { age: "300", "cache-control": "max-age=300" }, [null, revision]],
    ["invalid age", { age: "9007199254740992", "cache-control": "max-age=300" }, [null]],
    ["invalid lifetime", { "cache-control": "max-age=9007199254740992" }, [null, revision]],
    ...[
      9007199254740971, 9007199254740929, 9007199254740886, 9007199254740843,
    ].flatMap<FreshnessCase>((seconds) => [
      [
        `rounded cache age ${seconds}`,
        { age: String(seconds - 1), "cache-control": `max-age=${seconds}` },
        [null, revision],
      ],
      [
        `positive shared lifetime ${seconds}`,
        { age: String(seconds - 3), "cache-control": `s-maxage=${seconds}, max-age=0` },
        [null],
      ],
    ]),
    [
      "legacy response date",
      { date: "01/02/2024 GMT", "cache-control": "max-age=300" },
      [null, revision],
    ],
    ["legacy expiry", { expires: "01/02/2024 GMT" }, [null, revision]],
    ["future expiry", { expires: "2099-01-02T00:00:00Z" }, [null]],
    ["invalid expiry", { expires: "invalid" }, [null]],
    [
      "invalid date and expired expiry",
      { date: "invalid", expires: "2024-01-02T00:00:00Z" },
      [null, revision],
    ],
  ];
  const observations: Record<string, unknown> = {};
  for (const [index, [name, headers, validators]] of cases.entries()) {
    const client = freshnessClient(ctx.baseURL, `https://${index}-${nonce}.cimd-client.example`, [
      { headers: { etag: revision, ...headers } },
    ]);
    for (let attempt = 0; attempt < 2; attempt++) {
      const response = await client.authorize();
      expect(response.status, name).toBe(200);
      const body = await response.json();
      expect(new URL(body.url, ctx.baseURL).searchParams.get("client_id")).toBe(client.id);
    }
    const response = await ctx.actor().fetch(client.state);
    expect(response.status).toBe(200);
    const state = await response.json();
    expect(state, name).toEqual({
      stored: true,
      events: validators.length === 1 ? ["created"] : ["created", "refreshed"],
      requests: validators.map((etag) => sentValidators(etag)),
    });
    observations[name] = state;
  }
  return observations;
});

compatScenario(
  "CIMD replaces validators on revalidation and omits empty validators",
  async (ctx) => {
    const nonce = ctx.uniqueToken("validators");
    for (const [name, first, second, after] of [
      ["drop-etag", { etag: revision }, { etag: "" }, sentValidators(null)],
      [
        "drop-last-modified",
        { "last-modified": lastModified },
        { "last-modified": "" },
        sentValidators(null),
      ],
      [
        "preserve-last-modified",
        { etag: revision, "last-modified": lastModified },
        { etag: "" },
        sentValidators(null, lastModified),
      ],
    ] as const) {
      const client = freshnessClient(ctx.baseURL, `https://${name}-${nonce}.cimd-client.example`, [
        { headers: { "cache-control": "no-cache", ...first } },
        { status: 304, headers: second },
      ]);
      for (let attempt = 0; attempt < 2; attempt++) {
        const response = await client.authorize();
        expect(response.status, name).toBe(200);
        const body = await response.json();
        expect(new URL(body.url, ctx.baseURL).searchParams.get("client_id")).toBe(client.id);
      }
      const response = await client.authorize();
      const hasValidator = after.lastModified !== null;
      expect(response.status, name).toBe(hasValidator ? 200 : 400);
      if (!hasValidator) {
        expect(await response.json()).toEqual({
          error: "invalid_client",
          error_description: "Metadata document returned 304 without a conditional validator",
        });
      } else {
        const body = await response.json();
        expect(new URL(body.url, ctx.baseURL).searchParams.get("client_id")).toBe(client.id);
      }
      const observed = await ctx.actor().fetch(client.state);
      expect(observed.status).toBe(200);
      expect(await observed.json(), name).toEqual({
        stored: true,
        events: hasValidator ? ["created", "refreshed", "refreshed"] : ["created", "refreshed"],
        requests: [
          sentValidators(null),
          sentValidators(
            "etag" in first ? first.etag : null,
            "last-modified" in first ? first["last-modified"] : null,
          ),
          after,
        ],
      });
    }
  },
);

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
    const response = await fetchRequest(authorizationURL(ctx.baseURL, clientId), {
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

compatScenario("CIMD decodes metadata like Fetch before validating and storing it", async (ctx) => {
  const actor = ctx.actor("cimd-response-decoding");
  const cases = [
    { path: "bom", name: "CIMD App" },
    { path: "invalid-utf8", name: "broken \ufffd" },
    { path: "nonfinite", name: "CIMD App" },
    { path: "suffix", name: "CIMD App" },
    { path: "malformed", error: "Metadata document is not valid JSON" },
    { path: "non-ascii-suffix", contentType: "application/caf\xe9+json" },
    { path: "non-whitespace", contentType: "application/json\x85" },
    { path: "duplicate-type", contentType: "application/json, application/json" },
  ];
  const observed = [];
  for (const [index, fixture] of cases.entries()) {
    const origin = `https://${index}-${ctx.uniqueToken("decode")}.cimd-client.example`;
    const id = `${origin}/parse-${fixture.path}`;
    const response = await actor.fetch(authorizationURL(ctx.baseURL, id), {
      redirect: "manual",
      headers: { accept: "application/json" },
    });
    const result = await response.json();
    let error = fixture.error;
    if (fixture.contentType) {
      error = `Metadata document must be JSON (got Content-Type "${fixture.contentType}")`;
    }
    expect(response.status, fixture.path).toBe(error ? 400 : 200);
    if (error) {
      expect(result, fixture.path).toEqual({ error: "invalid_client", error_description: error });
    } else {
      expect(result.redirect).toBe(true);
      expect(new URL(result.url, ctx.baseURL).searchParams.get("client_id")).toBe(id);
    }
    const state = await actor.fetch(
      `${ctx.baseURL}/__test/cimd/discovery-state?clientId=${encodeURIComponent(id)}`,
    );
    expect(state.status).toBe(200);
    const snapshot = await state.json();
    expect(snapshot, fixture.path).toEqual({
      stored: !error,
      requests: [{ etag: null, redirect: "manual" }],
      events: error ? [] : ["created"],
      clientName: fixture.name ?? null,
    });
    observed.push({ path: fixture.path, status: response.status, error: result.error, snapshot });
  }
  return observed;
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
