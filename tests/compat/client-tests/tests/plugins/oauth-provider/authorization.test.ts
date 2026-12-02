import { createHmac } from "node:crypto";

import { Cookie } from "tough-cookie";
import { expect } from "vitest";

import { compareValues } from "../../../support/compare";
import { compatScenario } from "../../../support/scenario";

function observeGrantLifetime(
  {
    createdAt,
    expiresAt,
    ...record
  }: Record<string, unknown> & { createdAt: string; expiresAt: string },
  issuedAfter: number,
) {
  const created = Date.parse(createdAt);
  const lifetimeMs = Date.parse(expiresAt) - created;
  expect(created).toBeGreaterThanOrEqual(Math.floor(issuedAfter / 1000) * 1000);
  expect(created).toBeLessThanOrEqual(Date.now());
  expect(lifetimeMs).toBe(600000);
  return { ...record, lifetimeMs };
}

compatScenario(
  "OAuth authorization admits the real client and produces a signed login redirect",
  async (ctx) => {
    const actor = ctx.actor();
    const control = (input: Record<string, unknown>) =>
      actor.fetch(`${ctx.baseURL}/__test/server-api/oauth-provider-clients`, {
        method: "POST",
        redirect: "manual",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ mode: "interaction", ...input }),
      });
    const signup = await control({
      action: "signup",
      body: {
        email: ctx.uniqueEmail("oauth-authorization-owner"),
        name: "Owner",
        password: "password123",
      },
    });
    expect(signup.status).toBe(200);
    const errorCallback = "https://app.fixture.test/failed+request?keep=hello%20world&literal=~&";
    const cookie = signup.headers
      .getSetCookie()
      .filter((raw) => Boolean(Cookie.parse(raw)?.value))
      .map((raw) => raw.split(";")[0])
      .join("; ");
    const created = await control({
      headers: { cookie },
      body: {
        client_name: "Authorization client",
        redirect_uris: ["https://app.fixture.test/callback", errorCallback],
        scope: "openid email",
        token_endpoint_auth_method: "none",
      },
    });
    expect(created.status).toBe(201);
    const id = ((await created.json()) as any).client_id;
    const query = {
      client_id: id,
      response_type: "code",
      redirect_uri: "https://app.fixture.test/callback",
      scope: "email",
      state: "caller-state",
      extension_zero: 0,
      extension_large: 1e21,
      extension_object: { label: "value" },
      extension_list: ["literal", false, null, { nested: 1 }, ["a", "b"]],
      extension_null: null,
      code_challenge: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
      code_challenge_method: "S256",
    };
    const start = Date.now();
    const r = await control({
      action: "authorize",
      query,
      headers: { accept: "application/json" },
    });
    expect(r.status).toBe(200);
    const value = (await r.json()) as any;
    expect(value.redirect).toBe(true);
    const url = new URL(value.url, ctx.baseURL);
    expect(url.pathname).toBe("/login");
    expect(url.searchParams.get("client_id")).toBe(id);
    expect(url.searchParams.get("redirect_uri")).toBe(query.redirect_uri);
    expect(url.searchParams.get("scope")).toBe("email");
    expect(url.searchParams.get("state")).toBe("caller-state");
    expect(url.searchParams.get("extension_zero")).toBe("0");
    expect(url.searchParams.get("extension_large")).toBe("1e+21");
    expect(url.searchParams.get("extension_object")).toBe("[object Object]");
    expect(url.searchParams.getAll("extension_list")).toEqual([
      "literal",
      "false",
      "null",
      "[object Object]",
      "a,b",
    ]);
    expect(url.searchParams.has("extension_null")).toBe(false);
    const iat = Number(url.searchParams.get("ba_iat"));
    expect(iat).toBeGreaterThanOrEqual(start);
    expect(iat).toBeLessThanOrEqual(Date.now());
    expect(Number(url.searchParams.get("exp"))).toBe(Math.floor(iat / 1000) + 600);
    const canonical = new URLSearchParams(
      [...url.searchParams]
        .filter(([name]) => name !== "sig")
        .sort(([a, av], [b, bv]) => (a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0)),
    );
    expect(url.searchParams.get("sig")).toBe(
      createHmac("sha256", "compat-test-only-key-not-real-minimum-32chars")
        .update(canonical.toString())
        .digest("base64"),
    );
    const tampered = new URL(url);
    tampered.searchParams.set("sig", "tampered-signature");
    const finish = Date.now();
    expect(
      compareValues(
        { url: value.url },
        { url: tampered.href },
        {
          leftBaseURL: ctx.baseURL,
          rightBaseURL: ctx.baseURL,
          leftStartedAt: start,
          rightStartedAt: start,
          leftFinishedAt: finish,
          rightFinishedAt: finish,
          sessionCookieSecret: "compat-test-only-key-not-real-minimum-32chars",
        },
      ).length,
    ).toBeGreaterThan(0);
    const coercionFailure = await control({
      action: "authorize",
      headers: { accept: "application/json" },
      query: {
        ...query,
        extension_object: { toString: 42 },
      },
    });
    expect(coercionFailure.status).toBe(500);
    expect(await coercionFailure.text()).toBe("");
    expect(coercionFailure.headers.getSetCookie()).toEqual([]);
    const rejected = [];
    for (const [query, error] of [
      [
        {
          client_id: id,
          response_type: "code",
          redirect_uri: "https://app.fixture.test/callback",
          scope: 42,
          code_challenge: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
          code_challenge_method: "S256",
        },
        "invalid_request",
      ],
      [
        {
          client_id: id,
          response_type: "code",
          redirect_uri: "https://app.fixture.test/callback",
          scope: "email",
          resource: "https://unknown.fixture.test",
          code_challenge: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
          code_challenge_method: "S256",
        },
        "invalid_target",
      ],
      [
        {
          client_id: "missing-client",
          response_type: "code",
          redirect_uri: "https://app.fixture.test/callback",
        },
        "invalid_client",
      ],
      [
        {
          client_id: id,
          response_type: "code",
          redirect_uri: "https://evil.fixture.test/callback",
        },
        "invalid_redirect",
      ],
      [
        {
          client_id: id,
          response_type: "code",
          redirect_uri: errorCallback,
          scope: "forbidden",
          state: "caller-state",
        },
        "invalid_scope",
      ],
      [
        {
          client_id: id,
          response_type: "code",
          redirect_uri: "https://app.fixture.test/callback",
          scope: "email",
        },
        "invalid_request",
      ],
    ] as const) {
      const response = await control({
        action: "authorize",
        query,
        headers: { accept: "application/json" },
      });
      expect(response.status).toBe(200);
      const body = (await response.json()) as any;
      expect(new URL(body.url, ctx.baseURL).searchParams.get("error")).toBe(error);
      if (query.redirect_uri === errorCallback) {
        expect(body.url).toMatch(
          /^https:\/\/app\.fixture\.test\/failed\+request\?keep=hello%20world&literal=~&error=invalid_scope&error_description=/,
        );
      }
      rejected.push(body);
    }
    const headersOnly = await control({
      action: "authorize",
      query,
      headers: { accept: "application/json" },
      attachRequest: false,
    });
    expect(headersOnly.status).toBe(200);
    const headersOnlyBody = (await headersOnly.json()) as any;
    expect(new URL(headersOnlyBody.url, ctx.baseURL).pathname).toBe("/login");
    const reservedCallback =
      "https://app.fixture.test/callback?code=stale&keep=first&code=duplicate&state=stale&iss=stale&keep=second";
    const managedResponse = await control({
      action: "admin-create",
      headers: { cookie },
      body: {
        client_name: "Code client",
        redirect_uris: ["https://app.fixture.test/callback", reservedCallback],
        scope: "email",
        skip_consent: true,
        require_pkce: false,
      },
    });
    expect(managedResponse.status).toBe(201);
    const managed = (await managedResponse.json()) as any;
    const actualSession = (await (
      await control({ action: "session", headers: { cookie } })
    ).json()) as any;
    const codeStart = Date.now();
    const codeResponse = await control({
      action: "authorize",
      headers: { accept: "application/json", cookie },
      query: {
        client_id: managed.client_id,
        response_type: "code",
        redirect_uri: "https://app.fixture.test/callback",
        scope: "email",
        state: "code-state",
      },
    });
    expect(codeResponse.status).toBe(200);
    const codeValue = (await codeResponse.json()) as any;
    const callback = new URL(codeValue.url, ctx.baseURL);
    expect(callback.hostname).toBe("app.fixture.test");
    const code = callback.searchParams.get("code");
    expect(code).toMatch(/^[a-zA-Z0-9]{32}$/);
    expect(callback.searchParams.get("state")).toBe("code-state");
    const proof = (await (await control({ action: "grant-row", token: code })).json()) as any;
    expect(proof).not.toBeNull();
    expect(proof.value.type).toBe("authorization_code");
    expect(proof.value.userId).toBe(actualSession.user.id);
    expect(proof.value.sessionId).toBe(actualSession.session.id);
    expect(proof.value.authTime).toBe(new Date(actualSession.session.createdAt).getTime());
    expect(proof.value.query.client_id).toBe(managed.client_id);
    expect(proof.value.query.state).toBe("code-state");
    expect(proof.value.resource).toEqual([]);
    const observedProof = observeGrantLifetime(proof, codeStart);
    const publicQuery = {
      client_id: managed.client_id,
      response_type: "code",
      redirect_uri: "https://app.fixture.test/callback",
      scope: "email",
      state: "code-state",
    };
    const callbackQueries = [];
    for (const transport of ["private", "http"] as const) {
      const issuedAfter = Date.now();
      const response = await control({
        ...(transport === "http"
          ? { action: "protocol-http", path: "/oauth2/authorize" }
          : { action: "authorize" }),
        headers: { accept: "application/json", cookie },
        query: { ...publicQuery, redirect_uri: reservedCallback },
      });
      expect(response.status).toBe(200);
      const result = await response.json();
      const target = new URL(result.url);
      expect(target.searchParams.getAll("code")).toHaveLength(1);
      const code = target.searchParams.get("code");
      expect(code).toMatch(/^[a-zA-Z0-9]{32}$/);
      expect(target.searchParams.getAll("state")).toEqual(["code-state"]);
      expect(target.searchParams.getAll("iss")).toEqual([`${ctx.baseURL}/api/auth`]);
      expect(target.searchParams.getAll("keep")).toEqual(["first", "second"]);
      const stored = await (await control({ action: "grant-row", token: code })).json();
      expect(stored.value.query.redirect_uri).toBe(reservedCallback);
      expect(stored.value.query.state).toBe("code-state");
      expect(stored.value.userId).toBe(actualSession.user.id);
      expect(stored.value.sessionId).toBe(actualSession.session.id);
      callbackQueries.push({
        transport,
        result,
        stored: observeGrantLifetime(stored, issuedAfter),
      });
    }
    const nativeClientResponse = await control({
      action: "admin-create",
      headers: { cookie },
      body: {
        client_name: "Loopback client",
        redirect_uris: [
          "http://localhost:1234/callback",
          "http://127.0.0.1:1234/callback",
          "http://[::1]:1234/callback",
        ],
        application_type: "native",
        scope: "email",
        skip_consent: true,
        require_pkce: false,
      },
    });
    expect(nativeClientResponse.status).toBe(201);
    const nativeClient = await nativeClientResponse.json();
    const loopbackRedirects = [];
    for (const transport of ["private", "http"] as const) {
      for (const [redirect_uri, allowed] of [
        ["http://localhost:5678/callback", true],
        ["http://127.0.0.1:5678/callback", true],
        ["http://[::1]:5678/callback", true],
        ["http://LOCALHOST:5678/callback", false],
        ["http://127.1:5678/callback", false],
        ["http://127.0.0.1:5678/other/../callback", false],
      ] as const) {
        const issuedAfter = Date.now();
        const response = await control({
          ...(transport === "http"
            ? { action: "protocol-http", path: "/oauth2/authorize" }
            : { action: "authorize" }),
          headers: { accept: "application/json", cookie },
          query: { ...publicQuery, client_id: nativeClient.client_id, redirect_uri },
        });
        expect(response.status).toBe(200);
        expect(response.headers.getSetCookie()).toEqual([]);
        const result = await response.json();
        const target = new URL(result.url, ctx.baseURL);
        let stored = null;
        if (allowed) {
          expect(target.origin).toBe(new URL(redirect_uri).origin);
          expect(target.pathname).toBe("/callback");
          expect(target.searchParams.get("code")).toMatch(/^[a-zA-Z0-9]{32}$/);
          expect(target.searchParams.get("state")).toBe("code-state");
          stored = await (
            await control({ action: "grant-row", token: target.searchParams.get("code") })
          ).json();
          expect(stored.value.query.client_id).toBe(nativeClient.client_id);
          expect(stored.value.query.redirect_uri).toBe(redirect_uri);
          expect(stored.value.userId).toBe(actualSession.user.id);
          expect(stored.value.sessionId).toBe(actualSession.session.id);
        } else {
          expect(target.origin).toBe(new URL(ctx.baseURL).origin);
          expect(target.pathname).toBe("/api/auth/error");
          expect(target.searchParams.get("error")).toBe("invalid_redirect");
          expect(target.searchParams.has("code")).toBe(false);
          expect(target.searchParams.has("state")).toBe(false);
          expect(target.searchParams.has("iss")).toBe(false);
        }
        loopbackRedirects.push({
          transport,
          redirect_uri,
          allowed,
          result,
          stored: stored ? observeGrantLifetime(stored, issuedAfter) : null,
        });
      }
    }
    const fetchRedirects = [];
    for (const transport of ["private", "http"] as const) {
      for (const [mode, destination, status] of [
        ["cors", undefined, 200],
        ["cors", "document", 200],
        ["same-origin", "empty", 302],
        ["navigate", "empty", 302],
      ] as const) {
        const response = await control({
          ...(transport === "http"
            ? { action: "protocol-http", path: "/oauth2/authorize" }
            : { action: "authorize" }),
          headers: {
            accept: "text/html",
            "sec-fetch-mode": mode,
            ...(destination ? { "sec-fetch-dest": destination } : {}),
          },
          query: publicQuery,
        });
        expect(response.status, `${ctx.baseURL}:${transport}:${mode}:${destination}`).toBe(status);
        expect(response.headers.get("content-type")).toBe("application/json");
        expect(response.headers.getSetCookie()).toEqual([]);
        const result = status === 200 ? await response.json() : await response.text();
        if (status === 200) expect(result.redirect).toBe(true);
        else expect(result).toBe("");
        const location = status === 200 ? result.url : response.headers.get("location");
        const target = new URL(location, ctx.baseURL);
        expect(target.pathname).toBe("/login");
        expect(target.searchParams.get("client_id")).toBe(managed.client_id);
        fetchRedirects.push({ transport, mode, destination, status, result, location });
      }
    }
    const normalizedRedirects = [];
    const errorChannels = [];
    for (const transport of ["private", "http"] as const) {
      for (const [query, fragment, error, description, trusted] of [
        [
          { response_type: "", response_mode: "fragment" },
          true,
          "unsupported_response_type",
          "response_type must be one of: code",
          true,
        ],
        [
          { response_type: undefined, prompt: "select_account", response_mode: "fragment" },
          true,
          "invalid_request",
          "response_type is required",
          true,
        ],
        [
          { request: "", prompt: "select_account", response_mode: "fragment" },
          true,
          "request_not_supported",
          "request object not supported",
          true,
        ],
        [
          { client_id: "", prompt: "surprise" },
          false,
          "invalid_request",
          "client_id: client_id is required",
          false,
        ],
        [
          { code_challenge_method: "plain", dpop_jkt: "bad-value", response_mode: "fragment" },
          true,
          "invalid_request",
          "code_challenge_method must be one of: S256",
          true,
        ],
        [
          { redirect_uri: "relative" },
          false,
          "invalid_request",
          "redirect_uri: Invalid URL",
          false,
        ],
        [
          { redirect_uri: "relative", prompt: "select_account" },
          false,
          "invalid_request",
          "redirect_uri: Invalid URL",
          false,
        ],
        [
          { redirect_uri: "https://app.fixture.test/callback#" },
          false,
          "invalid_request",
          "redirect_uri: Redirect URI must not contain a fragment component",
          false,
        ],
        [
          { redirect_uri: "http://app.fixture.test/callback" },
          false,
          "invalid_request",
          "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)",
          false,
        ],
        [
          { redirect_uri: "javascript:alert(1)" },
          false,
          "invalid_request",
          "redirect_uri: URL cannot use javascript:, data:, or vbscript: scheme",
          false,
        ],
        [
          { redirect_uri: "http://localhost./callback" },
          false,
          "invalid_request",
          "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)",
          false,
        ],
        [
          { redirect_uri: "http://[::ffff:127.0.0.1]/callback" },
          false,
          "invalid_request",
          "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)",
          false,
        ],
        [
          { response_type: "token", redirect_uri: " https://app.fixture.test/callback " },
          false,
          "unsupported_response_type",
          "response_type must be one of: code",
          false,
        ],
        ...(transport === "private"
          ? ([
              [
                { response_type: "token", scope: 42 },
                true,
                "unsupported_response_type",
                "response_type must be one of: code",
                true,
              ],
              [
                { prompt: "surprise", display: 42, response_mode: "fragment" },
                true,
                "invalid_request",
                "prompt: unsupported prompt value: surprise",
                true,
              ],
              [
                { prompt: "select_account", scope: 42, response_mode: "fragment" },
                true,
                "invalid_request",
                "scope must be a string",
                true,
              ],
              [
                { claims: null, response_mode: "fragment" },
                true,
                "invalid_request",
                "claims: Invalid input",
                true,
              ],
            ] as const)
          : []),
        [
          { response_type: "token" },
          true,
          "unsupported_response_type",
          "response_type must be one of: code",
          true,
        ],
        [
          { response_type: "token", response_mode: "query" },
          false,
          "unsupported_response_type",
          "response_type must be one of: code",
          true,
        ],
        [
          { response_type: "code id_token" },
          true,
          "unsupported_response_type",
          "response_type must be one of: code",
          true,
        ],
        [
          { response_type: "code_token" },
          false,
          "unsupported_response_type",
          "response_type must be one of: code",
          true,
        ],
        [
          { response_type: "étokené" },
          true,
          "unsupported_response_type",
          "response_type must be one of: code",
          true,
        ],
        [
          { response_mode: "fragment", prompt: "surprise" },
          true,
          "invalid_request",
          "prompt: unsupported prompt value: surprise",
          true,
        ],
        ...(
          [
            [{ request: ["first", "second"] }, "request must not appear more than once"],
            [{ request_uri: ["first", "second"] }, "request_uri must not appear more than once"],
            ...(transport === "private"
              ? ([
                  [{ request: null }, "request must be a string"],
                  [{ request_uri: 42 }, "request_uri must be a string"],
                  [{ request: null, request_uri: null }, "request must be a string"],
                ] as const)
              : []),
          ] as const
        ).map(
          ([query, description]) => [query, false, "invalid_request", description, true] as const,
        ),
        [
          { client_id: "", request_uri: "urn:fixture:request" },
          false,
          "invalid_request",
          "client_id is required",
          false,
        ],
        ...(
          [
            [{ resource: "relative" }, "resource: Invalid input"],
            [{ resource: "relative", prompt: "select_account" }, "resource: Invalid input"],
            [
              { resource: "https://api.fixture.test/#" },
              "resource: resource must not contain a fragment",
            ],
            [
              { resource: "data:,literal" },
              "resource: resource cannot use javascript:, data:, or vbscript: scheme",
            ],
            [
              { resource: ["https://api.fixture.test/valid", "https://api.fixture.test/#"] },
              "resource[1]: resource must not contain a fragment",
            ],
            ...(transport === "private"
              ? ([
                  [{ resource: [] }, "resource: Too small: expected array to have >=1 items"],
                  [{ resource: [42] }, "resource: Invalid input"],
                  [{ resource: 42 }, "resource: Invalid input"],
                ] as const)
              : []),
          ] as const
        ).map(
          ([query, description]) =>
            [
              { ...query, response_mode: "fragment" },
              true,
              "invalid_request",
              description,
              true,
            ] as const,
        ),
        ...[
          { code_challenge_method: "" },
          { code_challenge_method: "plain" },
          { code_challenge_method: "plain", scope: "forbidden" },
          { code_challenge_method: "plain", prompt: "select_account" },
        ].map(
          (query) =>
            [
              { ...query, response_mode: "fragment" },
              true,
              "invalid_request",
              "code_challenge_method must be one of: S256",
              true,
            ] as const,
        ),
        [
          { response_mode: "fragment", scope: "forbidden" },
          false,
          "invalid_scope",
          "The following scopes are invalid: forbidden",
          true,
        ],
        [
          { response_type: "token", redirect_uri: "https://untrusted.fixture.test/callback" },
          false,
          "unsupported_response_type",
          "response_type must be one of: code",
          false,
        ],
      ] as const) {
        const response = await control({
          ...(transport === "http"
            ? { action: "protocol-http", path: "/oauth2/authorize" }
            : { action: "authorize" }),
          headers: { accept: "application/json", cookie },
          query: { ...publicQuery, ...query },
        });
        expect(response.status).toBe(200);
        expect(response.headers.getSetCookie()).toEqual([]);
        const result = await response.json();
        const target = new URL(result.url, ctx.baseURL);
        expect(target.hash.length > 0).toBe(fragment);
        expect(target.searchParams.has("error")).toBe(!fragment);
        const fields = fragment ? new URLSearchParams(target.hash.slice(1)) : target.searchParams;
        expect(fields.has("code")).toBe(false);
        expect(fields.get("error")).toBe(error);
        expect(fields.get("error_description")).toBe(description);
        if (trusted) {
          expect(target.hostname).toBe("app.fixture.test");
          expect(fields.get("state")).toBe(publicQuery.state);
          expect(fields.get("iss")).toBe(`${ctx.baseURL}/api/auth`);
        } else {
          expect(target.origin).toBe(new URL(ctx.baseURL).origin);
          expect(target.pathname).toBe("/api/auth/error");
          expect(fields.has("state")).toBe(false);
          expect(fields.has("iss")).toBe(false);
        }
        errorChannels.push({ transport, query, result });
      }
    }
    for (const transport of ["private", "http"] as const) {
      const issuedAfter = Date.now();
      const response = await control({
        ...(transport === "http"
          ? { action: "protocol-http", path: "/oauth2/authorize" }
          : { action: "authorize" }),
        headers: { accept: "application/json", cookie },
        query: { ...publicQuery, redirect_uri: "\uFEFF https://app.fixture.test/callback \u00A0" },
      });
      expect(response.status).toBe(200);
      const result = await response.json();
      const target = new URL(result.url, ctx.baseURL);
      expect(target.hostname).toBe("app.fixture.test");
      const code = target.searchParams.get("code");
      expect(code).toMatch(/^[a-zA-Z0-9]{32}$/);
      const stored = await (await control({ action: "grant-row", token: code })).json();
      expect(stored.value.query.redirect_uri).toBe(publicQuery.redirect_uri);
      expect(stored.value.query.state).toBe(publicQuery.state);
      expect(stored.value.userId).toBe(actualSession.user.id);
      expect(stored.value.sessionId).toBe(actualSession.session.id);
      normalizedRedirects.push({
        transport,
        result,
        stored: observeGrantLifetime(stored, issuedAfter),
      });
    }
    const confirmationHints = [];
    for (const transport of ["private", "http"] as const) {
      for (const [hint, prompt] of [
        ["", undefined],
        ["bad-value", undefined],
        ["A".repeat(42) + "+", undefined],
        ["A".repeat(43) + "\n", undefined],
        ["bad-value", "select_account"],
      ] as const) {
        const response = await control({
          ...(transport === "http"
            ? { action: "protocol-http", path: "/oauth2/authorize" }
            : { action: "authorize" }),
          headers: { accept: "application/json", cookie },
          query: { ...publicQuery, dpop_jkt: hint, ...(prompt ? { prompt } : {}) },
        });
        expect(response.status).toBe(200);
        expect(response.headers.getSetCookie()).toEqual([]);
        const result = await response.json();
        const target = new URL(result.url, ctx.baseURL);
        expect(target.searchParams.has("code")).toBe(false);
        expect(target.hostname).toBe("app.fixture.test");
        expect(target.searchParams.get("error")).toBe("invalid_request");
        expect(target.searchParams.get("error_description")).toBe(
          "dpop_jkt: dpop_jkt must be a base64url-encoded SHA-256 JWK thumbprint",
        );
        confirmationHints.push({ transport, hint, prompt, result });
      }
      const hint = "A".repeat(42) + "B";
      const response = await control({
        ...(transport === "http"
          ? { action: "protocol-http", path: "/oauth2/authorize" }
          : { action: "authorize" }),
        headers: { accept: "application/json", cookie },
        query: { ...publicQuery, dpop_jkt: hint },
      });
      expect(response.status).toBe(200);
      const result = await response.json();
      const target = new URL(result.url, ctx.baseURL);
      const token = target.searchParams.get("code");
      expect(token).toMatch(/^[a-zA-Z0-9]{32}$/);
      const proof = await (await control({ action: "grant-row", token })).json();
      expect(proof.value.query.dpop_jkt).toBe(hint);
      expect(proof.value.userId).toBe(actualSession.user.id);
      expect(proof.value.sessionId).toBe(actualSession.session.id);
      confirmationHints.push({ transport, hint, result, proof });
    }
    const promptAuthorizations = [];
    for (const transport of ["private", "http"] as const) {
      for (const [prompt, description] of [
        ["", "prompt must include at least one value"],
        ["surprise", "unsupported prompt value: surprise"],
        ["login\tconsent", "unsupported prompt value: login\tconsent"],
        ["none login", "prompt=none cannot be combined with other prompt values"],
        ["none select_account", "prompt=none cannot be combined with other prompt values"],
        ["none login surprise", "unsupported prompt value: surprise"],
        ["\uFEFFlogin\u00A0", null],
      ] as const) {
        const response = await control({
          ...(transport === "http"
            ? { action: "protocol-http", path: "/oauth2/authorize" }
            : { action: "authorize" }),
          headers: { accept: "application/json", cookie },
          query: { ...publicQuery, prompt },
        });
        expect(response.status).toBe(200);
        expect(response.headers.getSetCookie()).toEqual([]);
        const result = await response.json();
        const target = new URL(result.url, ctx.baseURL);
        expect(target.searchParams.has("code")).toBe(false);
        if (description === null) {
          expect(target.pathname).toBe("/login");
          expect(target.searchParams.get("prompt")).toBe(prompt);
        } else {
          expect(target.hostname, `${ctx.baseURL}:${transport}:${prompt}`).toBe("app.fixture.test");
          expect(target.searchParams.get("error")).toBe("invalid_request");
          expect(target.searchParams.get("error_description")).toBe(`prompt: ${description}`);
          expect(target.searchParams.get("state")).toBe(publicQuery.state);
        }
        promptAuthorizations.push({ transport, prompt, result });
      }
      const response = await control({
        ...(transport === "http"
          ? { action: "protocol-http", path: "/oauth2/authorize" }
          : { action: "authorize" }),
        headers: { accept: "application/json", cookie },
        query: { ...publicQuery, prompt: "none none" },
      });
      expect(response.status).toBe(200);
      const result = await response.json();
      const target = new URL(result.url, ctx.baseURL);
      const token = target.searchParams.get("code");
      expect(target.hostname).toBe("app.fixture.test");
      expect(token).toMatch(/^[a-zA-Z0-9]{32}$/);
      const proof = await (await control({ action: "grant-row", token })).json();
      expect(proof.value.userId).toBe(actualSession.user.id);
      expect(proof.value.sessionId).toBe(actualSession.session.id);
      expect(proof.value.query.prompt).toBe("none none");
      promptAuthorizations.push({ transport, prompt: "none none", result, proof });
    }
    const publicRejected = [];
    for (const [name, values] of [
      ["max_age", ["0", "86400"]],
      ["scope", ["email", "email"]],
      ["client_id", [managed.client_id, managed.client_id]],
      ["state", ["code-state", "code-state"]],
    ] as const) {
      const response = await control({
        action: "protocol-http",
        path: "/oauth2/authorize",
        headers: { accept: "application/json", cookie },
        query: { ...publicQuery, [name]: values },
      });
      expect(response.status).toBe(200);
      const result = await response.json();
      const target = new URL(result.url, ctx.baseURL);
      expect(target.searchParams.get("error"), `${ctx.baseURL}:repeated ${name}`).toBe(
        "invalid_request",
      );
      expect(target.searchParams.get("error_description")).toBe(
        name === "max_age" ? "max_age: Invalid input" : `${name} must not appear more than once`,
      );
      expect(target.searchParams.has("code")).toBe(false);
      expect(response.headers.getSetCookie()).toEqual([]);
      publicRejected.push({ name, result });
    }
    const publicLogin = await control({
      action: "protocol-http",
      path: "/oauth2/authorize",
      headers: { accept: "application/json" },
      query: { ...publicQuery, extension_hint: ["second", "first", "second"] },
    });
    expect(publicLogin.status).toBe(200);
    const publicLoginValue = await publicLogin.json();
    const publicLoginTarget = new URL(publicLoginValue.url, ctx.baseURL);
    expect(publicLoginTarget.pathname).toBe("/login");
    expect(publicLoginTarget.searchParams.getAll("extension_hint")).toEqual([
      "second",
      "first",
      "second",
    ]);
    const postAuthorizations = [];
    for (const [contentType, age] of [
      ["application/json", 86400],
      ["application/x-www-form-urlencoded", "86400"],
      ["application/jsonapplication/x-www-form-urlencoded", 86400],
    ] as const) {
      const body = { ...publicQuery, max_age: age };
      const response = await control({
        action: "protocol-http",
        path: "/oauth2/authorize",
        method: "POST",
        contentType,
        headers: { accept: "application/json", cookie },
        query: { client_id: "not-the-body-client", response_type: "token" },
        body,
        ...(contentType !== "application/x-www-form-urlencoded"
          ? { rawBody: JSON.stringify(body) }
          : {}),
      });
      if (contentType !== "application/x-www-form-urlencoded") {
        expect(response.status).toBe(415);
        const result = await response.json();
        expect(result).toEqual({
          code: "UNSUPPORTED_MEDIA_TYPE",
          message: `Content-Type "${contentType}" is not allowed. Allowed types: application/x-www-form-urlencoded`,
        });
        expect(response.headers.getSetCookie()).toEqual([]);
        postAuthorizations.push({ contentType, result });
        continue;
      }
      expect(response.status, `${ctx.baseURL}:${contentType}`).toBe(200);
      const result = await response.json();
      const callback = new URL(result.url, ctx.baseURL);
      expect(callback.hostname, `${ctx.baseURL}:${contentType}`).toBe("app.fixture.test");
      const code = callback.searchParams.get("code");
      expect(code).toMatch(/^[a-zA-Z0-9]{32}$/);
      const proof = await (await control({ action: "grant-row", token: code })).json();
      expect(proof.value.userId).toBe(actualSession.user.id);
      expect(proof.value.sessionId).toBe(actualSession.session.id);
      expect(proof.value.query.client_id).toBe(managed.client_id);
      expect(proof.value.query.response_type).toBe("code");
      expect(proof.value.query).not.toHaveProperty("max_age");
      postAuthorizations.push({ contentType, result, proof });
    }
    const nonfiniteAuthorizations = [];
    const nonfiniteBody =
      JSON.stringify(publicQuery).slice(0, -1) +
      ',"extension_scalar":1e400,"extension_array":[1e400,[1e400]],"exp":1e400}';
    for (const authenticated of [false, true]) {
      const response = await control({
        action: "protocol-http",
        path: "/oauth2/authorize",
        method: "POST",
        contentType: "application/jsonapplication/x-www-form-urlencoded",
        rawBody: nonfiniteBody,
        headers: { accept: "application/json", ...(authenticated ? { cookie } : {}) },
      });
      expect(response.status).toBe(415);
      const result = await response.json();
      expect(result.code).toBe("UNSUPPORTED_MEDIA_TYPE");
      expect(response.headers.getSetCookie()).toEqual([]);
      nonfiniteAuthorizations.push({ authenticated, result });
    }
    return {
      redirectPolicy: ctx.snapshot(
        await assertRedirectPolicy(control, cookie, managed, actualSession, ctx.baseURL),
      ),
      nonfiniteAuthorizations: ctx.snapshot(nonfiniteAuthorizations),
      callbackQueries: ctx.snapshot(callbackQueries),
      normalizedRedirects: ctx.snapshot(normalizedRedirects),
      loopbackRedirects: ctx.snapshot(loopbackRedirects),
      fetchRedirects: ctx.snapshot(fetchRedirects),
      errorChannels: ctx.snapshot(errorChannels),
      confirmationHints: ctx.snapshot(confirmationHints),
      promptAuthorizations: ctx.snapshot(promptAuthorizations),
      postAuthorizations: ctx.snapshot(postAuthorizations),
      publicRejected: ctx.snapshot(publicRejected),
      publicLogin: ctx.snapshot(publicLoginValue),
      authorizationSession: ctx.snapshot(actualSession),
      code: ctx.snapshot(codeValue),
      proof: ctx.snapshot(observedProof),
      redirect: ctx.snapshot(value),
      rejected: ctx.snapshot(rejected),
      headersOnly: headersOnlyBody,
    };
  },
);

async function assertRedirectPolicy(
  control: (input: Record<string, unknown>) => Promise<Response>,
  cookie: string,
  client: any,
  session: any,
  baseURL: string,
) {
  const policy = (input: Record<string, unknown>) => control({ ...input, mode: "redirect-policy" });
  const registered = client.redirect_uris;
  const preview = "https://preview.fixture.test/callback";
  const variants: Record<string, string> = {};
  for (const [name, patch] of [
    ["disabled", {}],
    ["grant", { grant_types: ["refresh_token"], response_types: [] }],
  ] as const) {
    const response = await policy({
      action: "admin-create",
      headers: { cookie },
      body: {
        client_name: `Redirect ${name}`,
        redirect_uris: registered,
        scope: "email",
        skip_consent: true,
        require_pkce: false,
        ...patch,
      },
    });
    expect(response.status).toBe(201);
    variants[name] = (await response.json()).client_id;
    if (name === "disabled") {
      // Disabling a persisted client is operator-managed, not a create input.
      const disabled = await policy({
        action: "backchannel-uri",
        clientId: variants[name],
        uri: "https://app.fixture.test/backchannel",
        disabled: true,
      });
      expect(disabled.status).toBe(200);
    }
  }
  const results = [];
  type PolicyCase = {
    patch: Record<string, unknown>;
    uri: string;
    code?: boolean;
    called: boolean;
    defaultResult?: boolean;
    callbackUri?: string;
    error?: string;
    trusted?: boolean;
    fragment?: boolean;
    status?: number;
  };
  for (const transport of ["private", "http"] as const) {
    const cases: PolicyCase[] = [
      { patch: {}, uri: preview, code: true, called: true, defaultResult: false },
      {
        patch: {},
        uri: "\uFEFF https://preview.fixture.test/callback \u00A0",
        code: true,
        called: true,
        defaultResult: false,
        callbackUri: preview,
      },
      {
        patch: {},
        uri: "https://preview.fixture.test/a/../callback",
        code: true,
        called: true,
        defaultResult: false,
      },
      { patch: {}, uri: registered[1], code: true, called: true, defaultResult: true },
      {
        patch: {},
        uri: registered[0],
        error: "invalid_redirect",
        called: true,
        defaultResult: true,
      },
      {
        patch: {},
        uri: "https://throw.fixture.test/callback",
        error: "invalid_redirect",
        called: true,
        defaultResult: false,
      },
      {
        patch: {},
        uri: "https://user:pass@preview.fixture.test/callback",
        error: "invalid_redirect",
        called: false,
      },
      {
        patch: { response_type: "token" },
        uri: preview,
        error: "unsupported_response_type",
        trusted: true,
        fragment: true,
        called: true,
        defaultResult: false,
      },
      {
        patch: { response_type: "token" },
        uri: registered[0],
        error: "unsupported_response_type",
        called: true,
        defaultResult: true,
      },
      {
        patch: { response_type: "token" },
        uri: "https://throw.fixture.test/callback",
        error: "unsupported_response_type",
        called: true,
        defaultResult: false,
      },
      {
        patch: { prompt: "surprise", response_mode: "query" },
        uri: preview,
        error: "invalid_request",
        trusted: true,
        called: true,
        defaultResult: false,
      },
      {
        patch: { response_type: "token" },
        uri: ` ${preview}`,
        error: "unsupported_response_type",
        trusted: true,
        fragment: true,
        called: true,
        defaultResult: false,
      },
      {
        patch: { request: "", response_mode: "fragment" },
        uri: preview,
        error: "request_not_supported",
        trusted: true,
        fragment: true,
        called: true,
        defaultResult: false,
      },
      {
        patch: { client_id: variants.grant },
        uri: preview,
        error: "unauthorized_client",
        called: false,
      },
      {
        patch: { client_id: variants.grant, response_type: "token" },
        uri: preview,
        error: "unsupported_response_type",
        trusted: true,
        fragment: true,
        called: true,
        defaultResult: false,
      },
      {
        patch: { client_id: variants.disabled },
        uri: preview,
        error: "client_disabled",
        called: false,
      },
      {
        patch: { client_id: variants.disabled, response_type: "token" },
        uri: preview,
        error: "unsupported_response_type",
        called: false,
      },
      {
        patch: { client_id: "unknown-redirect-client" },
        uri: preview,
        error: "invalid_client",
        called: false,
      },
      {
        patch: { client_id: ` ${client.client_id}`, response_type: "token" },
        uri: preview,
        error: "unsupported_response_type",
        called: false,
      },
      {
        patch: { prompt: "select_account" },
        uri: preview,
        error: "unsupported_prompt_select_account",
        called: false,
      },
      ...[
        "https://user:pass@preview.fixture.test/callback",
        "https://:pass@preview.fixture.test/callback",
        "https://preview.fixture.test/callback#",
        "javascript:preview.fixture.test",
        "http://preview.fixture.test/callback",
      ].map((uri) => ({
        patch: { response_type: "token" },
        uri,
        error: "unsupported_response_type",
        called: false,
      })),
      {
        patch: { response_type: "token" },
        uri: `\uFEFF${preview}`,
        error: "unsupported_response_type",
        called: false,
      },
      ...(transport === "private"
        ? [
            {
              patch: { client_id: [client.client_id], response_type: "token" },
              uri: preview,
              error: "unsupported_response_type",
              called: false,
            },
          ]
        : []),
    ];
    for (const test of cases) {
      const query = {
        client_id: client.client_id,
        response_type: "code",
        redirect_uri: test.uri,
        scope: "email",
        state: "policy-state",
        ...test.patch,
      };
      const issuedAfter = Date.now();
      const response = await policy({
        ...(transport === "http"
          ? { action: "protocol-http", path: "/oauth2/authorize" }
          : { action: "authorize" }),
        headers: { accept: "application/json", cookie },
        query,
      });
      expect(response.status, JSON.stringify({ transport, test })).toBe(200);
      expect(response.headers.getSetCookie()).toEqual([]);
      const calls = await (await policy({ action: "redirect-policy-calls" })).json();
      expect(calls, JSON.stringify({ transport, query })).toEqual(
        test.called
          ? [{ uri: test.callbackUri ?? test.uri, registered, defaultResult: test.defaultResult }]
          : [],
      );
      const result = await response.json();
      const target = new URL(result.url, baseURL);
      let stored = null;
      if (test.code) {
        const code = target.searchParams.get("code");
        expect(code).toMatch(/^[a-zA-Z0-9]{32}$/);
        expect(target.searchParams.get("state")).toBe("policy-state");
        expect(target.searchParams.get("iss")).toBe(`${baseURL}/api/auth`);
        stored = await (await policy({ action: "grant-row", token: code })).json();
        expect(stored.value.query.redirect_uri).toBe(test.callbackUri ?? test.uri);
        expect(stored.value.query.client_id).toBe(client.client_id);
        expect(stored.value.userId).toBe(session.user.id);
        expect(stored.value.sessionId).toBe(session.session.id);
      } else {
        const fragment = "fragment" in test && test.fragment;
        expect(Boolean(target.hash)).toBe(Boolean(fragment));
        const fields = fragment ? new URLSearchParams(target.hash.slice(1)) : target.searchParams;
        expect(fields.get("error")).toBe(test.error);
        expect(fields.has("code")).toBe(false);
        if ("trusted" in test && test.trusted) {
          expect(target.hostname).toBe("preview.fixture.test");
          expect(fields.get("state")).toBe("policy-state");
          expect(fields.get("iss")).toBe(`${baseURL}/api/auth`);
        } else {
          expect(target.origin).toBe(new URL(baseURL).origin);
          expect(target.pathname).toBe("/api/auth/error");
          expect(fields.has("state")).toBe(false);
          expect(fields.has("iss")).toBe(false);
        }
      }
      results.push({
        transport,
        query,
        result,
        calls,
        stored: stored ? observeGrantLifetime(stored, issuedAfter) : null,
      });
    }
  }
  return results;
}
