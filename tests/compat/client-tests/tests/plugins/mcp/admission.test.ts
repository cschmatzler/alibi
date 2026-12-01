import { createHash } from "node:crypto";

import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from "jose";
import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

const issuer = "https://issuer.fixture.test/mcp";
const audience = "https://mcp.fixture.test/mcp/";
const metadata =
  'resource_metadata="https://mcp.fixture.test/.well-known/oauth-protected-resource/mcp"';

compatScenario(
  "MCP shares an in-flight key service failure and retries after recovery",
  async (ctx) => {
    const base = `${ctx.baseURL}/__test/mcp`;
    const fetchFrom = ctx.actor("mcp-outage").fetch;
    expect((await fetchFrom(`${base}/outage/prepare`, { method: "POST" })).status).toBe(200);
    const source = await fetchFrom(`${base}/sign`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        iss: issuer,
        aud: audience,
        azp: "outage-client",
        sub: "member",
        scope: "mcp:read",
      }),
    });
    expect(source.status).toBe(200);
    const { token } = (await source.json()) as { token: string };
    const status = async () => {
      const response = await fetch(`${base}/outage/status`);
      expect(response.status).toBe(200);
      return (await response.json()) as { requests: number; fetches: number };
    };
    const admit = () =>
      fetchFrom(`${base}/outage`, { headers: { authorization: `Bearer ${token}` } });
    const before = await status();
    const first = admit();
    let second: Promise<Response> | undefined;
    try {
      await expect.poll(status, { interval: 20, timeout: 2_000 }).toEqual({
        requests: before.requests + 1,
        fetches: before.fetches + 1,
      });
      second = admit();
      await expect
        .poll(async () => (await status()).requests, { interval: 20, timeout: 2_000 })
        .toBe(before.requests + 2);
    } finally {
      expect((await fetchFrom(`${base}/outage/release`, { method: "POST" })).status).toBe(200);
      for (const response of await Promise.all(
        [first, second].filter((call) => call !== undefined),
      )) {
        expect(response.status).toBe(503);
        expect(await response.json()).toEqual({ code: "KEY_SERVICE_UNAVAILABLE" });
      }
    }
    const duringOutage = await status();
    expect(duringOutage.fetches - before.fetches).toBe(1);
    expect((await fetchFrom(`${base}/outage/restore`, { method: "POST" })).status).toBe(200);
    for (let request = 0; request < 2; request++) {
      const recovered = await admit();
      expect(recovered.status).toBe(200);
      expect(await recovered.json()).toEqual({
        client: "outage-client",
        subject: "member",
        scope: "mcp:read",
      });
    }
    const recovered = await status();
    expect(recovered.fetches - duringOutage.fetches).toBe(1);
    return {
      outageFetches: duringOutage.fetches - before.fetches,
      recoveryFetches: recovered.fetches - duringOutage.fetches,
    };
  },
);

compatScenario(
  "MCP admits verified access tokens and challenges for missing authority",
  async (ctx) => {
    const fetch = ctx.actor("mcp-admission").fetch;
    const base = `${ctx.baseURL}/__test/mcp`;
    expect((await fetch(`${base}/prepare`, { method: "POST" })).status).toBe(200);
    const sign = async (overrides: Record<string, unknown> = {}) => {
      const response = await fetch(`${base}/sign`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          iss: issuer,
          aud: audience,
          azp: "test-client",
          sub: "test-subject",
          scope: "mcp:read",
          ...overrides,
        }),
      });
      expect(response.status).toBe(200);
      const payload = (await response.json()) as { token: string };
      expect(payload.token.split(".")).toHaveLength(3);
      return payload.token;
    };
    const observations: { status: number; body: unknown; challenge: string | null }[] = [];
    const admit = async (
      route: string,
      expectedStatus: number,
      authorization?: string,
      dpop?: string,
    ) => {
      const headers = new Headers();
      if (authorization) headers.set("authorization", authorization);
      if (dpop) headers.set("dpop", dpop);
      const response = await fetch(`${base}/${route}`, { headers });
      const body = (await response.json()) as unknown;
      const challenge = response.headers.get("www-authenticate");
      expect(response.status, JSON.stringify(body)).toBe(expectedStatus);
      if (expectedStatus === 401 || expectedStatus === 403) {
        expect(body).toMatchObject({ jsonrpc: "2.0", id: null, error: { code: -32000 } });
        expect(response.headers.get("access-control-expose-headers")).toBe("WWW-Authenticate");
      }
      const observation = { status: response.status, body, challenge };
      observations.push(observation);
      return observation;
    };

    const missing = await admit("local", 401);
    expect(missing.challenge).toBe(`Bearer ${metadata}, scope="mcp:read mcp:write"`);
    expect(missing.body).toMatchObject({ error: { message: "missing authorization header" } });

    const token = await sign();
    const read = await admit("local", 200, `Bearer ${token}`);
    expect(read.body).toEqual({
      client: "test-client",
      subject: "test-subject",
      scope: "mcp:read",
    });

    const readCount = async () => {
      const response = await fetch(`${base}/cache/count`);
      expect(response.status).toBe(200);
      return ((await response.json()) as { fetches: number }).fetches;
    };
    const previousFetches = await readCount();
    await admit("cache/first", 200, `Bearer ${token}`);
    const firstFetches = await readCount();
    expect(firstFetches - previousFetches).toBe(1);
    await admit("cache/second", 200, `Bearer ${token}`);
    expect(await readCount()).toBe(firstFetches);

    const scope = await admit("local", 403, `Bearer ${await sign({ scope: "mcp:write" })}`);
    expect(scope.challenge).toBe(
      `Bearer error="insufficient_scope", scope="mcp:read", ${metadata}, error_description="access token is missing required scope: mcp:read"`,
    );
    const write = await admit("local?write", 403, `Bearer ${token}`);
    expect(write.challenge).toBe(
      `Bearer error="insufficient_scope", scope="mcp:write", ${metadata}, error_description="Writing needs additional access"`,
    );

    const badAudience = await admit(
      "local",
      401,
      `Bearer ${await sign({ aud: "https://other.test" })}`,
    );
    expect(badAudience.challenge).toContain('error_description="invalid access token"');
    const missingClient = await admit("local", 401, `Bearer ${await sign({ azp: undefined })}`);
    expect(missingClient.challenge).toContain('error_description="invalid access token"');
    const expired = await admit("local", 401, `DPoP ${await sign({ exp: 1 })}`);
    expect(expired.challenge).toContain(
      'DPoP error="invalid_token", error_description="token expired"',
    );

    const opaque = await admit("remote", 200, "Bearer opaque-active");
    expect(opaque.body).toEqual({
      client: "introspected-client",
      subject: "introspected-subject",
      scope: "mcp:read",
    });
    const inactive = await admit("remote", 401, "Bearer opaque-inactive");
    expect(inactive.challenge).toContain('error_description="token inactive"');
    const inactiveJwt = await admit("remote", 401, `Bearer ${token}`);
    expect(inactiveJwt.challenge).toContain('error_description="token inactive"');
    const [head, payload, signature] = token.split(".") as [string, string, string];
    const invalidSignature = `${head}.${payload}.${signature[0] === "A" ? "B" : "A"}${signature.slice(1)}`;
    const tampered = await admit("remote", 401, `Bearer ${invalidSignature}`);
    expect(tampered.challenge).toContain('error_description="invalid access token"');

    const signing = await generateKeyPair("ES256");
    const jwk = await exportJWK(signing.publicKey);
    const bound = await sign({ cnf: { jkt: await calculateJwkThumbprint(jwk) } });
    const wrongScheme = await admit("local", 401, `Bearer ${bound}`);
    expect(wrongScheme.challenge).toContain(
      'DPoP error="invalid_token", error_description="DPoP-bound access token requires the DPoP authorization scheme"',
    );
    const noProof = await admit("local", 401, `DPoP ${bound}`);
    expect(noProof.challenge).toContain('DPoP error="invalid_dpop_proof"');
    const proof = await new SignJWT({
      htm: "GET",
      htu: `${base}/local`,
      ath: createHash("sha256").update(bound).digest("base64url"),
    })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
      .setIssuedAt()
      .setJti(crypto.randomUUID())
      .sign(signing.privateKey);
    const accepted = await admit("local", 200, `DPoP ${bound}`, proof);
    expect(accepted.body).toEqual(read.body);
    const replay = await admit("local", 401, `DPoP ${bound}`, proof);
    expect(replay.challenge).toContain('DPoP error="invalid_dpop_proof"');
    return observations;
  },
);
