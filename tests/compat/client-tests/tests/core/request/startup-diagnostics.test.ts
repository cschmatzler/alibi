import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "startup logs ordered plugin endpoint conflicts and invalid trusted proxy entries",
  async (ctx) => {
    type Diagnostic = {
      label: string;
      status: number | "invalid-route-pattern";
      logs: { level: string; message: string }[];
      routed: { status: number; body: { owner: string; params: Record<string, string> } }[];
      middlewareHits: { owner: string; pattern: string; params: Record<string, string> }[];
      direct: ({ key: string; body: unknown } | { key: string; status: number })[];
      documented: string[];
      referenceHookPhases: string[];
    };
    const response = await ctx.rawRequest({ path: "/api/auth/__test/startup-diagnostics" });
    expect(response.status).toBe(200);
    const { testMode, cases: observations } = response.body as {
      testMode: boolean;
      cases: Diagnostic[];
    };
    expect(testMode).toEqual(expect.any(Boolean));
    expect(observations.map(({ label, status }) => [label, status])).toEqual([
      ["distinct-methods", 200],
      ["ordered-conflicts", 200],
      ["same-plugin-and-pathless", 200],
      ["route-precedence", 200],
      ["catch-all-routes", 200],
      ["cache-refresh-stateless", 200],
      ["cache-refresh-database", 200],
      ["cache-refresh-secondary", 200],
      ["single-segment-wildcards", 200],
      ["method-wildcards", 200],
      ["trailing-slash-selection", 200],
      ["parameter-modifiers", 200],
      ["relative-and-required-catch-all", 200],
      ["base-url-selects-mount", 200],
      ["short-secret-diagnostics", 200],
      ["low-entropy-secret-diagnostics", 200],
      ["managed-secret-diagnostics", 200],
      ["regex-route-grammar", 200],
      ["middleware-route-grammar", 200],
      ["core-endpoint-priority", 200],
      ["endpoint-key-replacement", 200],
      ["numeric-endpoint-key-order", 200],
      ["published-keys-without-overrides", 200],
      ["custom-endpoints-replace-published-keys", 200],
      ["published-keys-replace-custom-endpoints", 200],
      ["replace-jwks-at-shared-path", 200],
      ["replace-schema-at-shared-reference-path", 200],
      ["invalid-endpoint-pattern-at-http-dispatch", "invalid-route-pattern"],
      ["invalid-middleware-pattern-at-http-dispatch", "invalid-route-pattern"],
      ["replaced-invalid-endpoint-pattern", 200],
      ["ordered-and-undefined-route-params", 200],
      ["better-call-brace-groups", 200],
    ]);
    expect(observations[0]!.logs).toEqual([]);
    expect(observations[1]!.logs).toHaveLength(2);
    expect(observations[1]!.logs[0]).toMatchObject({
      level: "error",
      message: expect.stringContaining(
        '  - "/diagnostic/z" [POST, GET] used by plugins: plugin1, plugin2, plugin3\n' +
          '  - "/diagnostic/a" [DELETE] used by plugins: plugin1, plugin2',
      ),
    });
    expect(observations[1]!.logs[1]).toEqual({
      level: "warn",
      message:
        "Ignoring invalid `advanced.ipAddress.trustedProxies` entries: invalid, 192.0.2.0/33, 2001:db8::/129, 192.0.2.0/+1, invalid. Each entry must be an IP address or CIDR range.",
    });
    expect(observations[2]!.logs).toEqual([
      {
        level: "error",
        message: expect.stringContaining(
          '  - "/diagnostic/same" [GET] used by plugins: plugin1\n\n',
        ),
      },
    ]);
    expect(observations[3]!.logs).toEqual([
      {
        level: "error",
        message: expect.stringContaining(
          '  - "/diagnostic/tie" [GET] used by plugins: plugin1, plugin2\n\n',
        ),
      },
    ]);
    function handled(owner: string, params = {}) {
      return { status: 200, body: { owner, params } };
    }
    expect(observations[3]!.routed).toEqual([
      handled("plugin2", { last: "end" }),
      handled("plugin1", { left: "other" }),
      handled("plugin2"),
      handled("plugin1", { choice: "other" }),
      handled("plugin1"),
    ]);
    expect(observations[4]!.logs).toEqual([]);
    expect(observations[4]!.routed).toEqual([
      handled("plugin1", { _: "" }),
      handled("plugin2", { file: "a/b/c%20d" }),
      handled("plugin3", { directory: "folder" }),
      handled("plugin2", { file: "exact/folder/readme" }),
    ]);
    expect(observations[5]!.logs).toEqual([]);
    for (const diagnostic of observations.slice(6, 8)) {
      expect(diagnostic.logs).toEqual([
        {
          level: "warn",
          message:
            "[better-auth] `session.cookieCache.refreshCache` is enabled while `database` or `secondaryStorage` is configured. `refreshCache` is meant for stateless (DB-less) setups. Disabling `refreshCache` — remove it from your config to silence this warning.",
        },
      ]);
    }
    const notFound = { status: 404, body: null };
    expect(observations[8]!.logs).toEqual([]);
    expect(observations[8]!.routed).toEqual([
      handled("plugin1"),
      handled("plugin1", { "0": "one" }),
      notFound,
      handled("plugin1", { "0": "one", "1": "two" }),
      handled("plugin1", { "0": "one" }),
      notFound,
      handled("plugin2", { name: "one" }),
    ]);
    expect(observations[9]!.logs).toEqual([
      {
        level: "error",
        message: expect.stringContaining(
          '  - "/diagnostic/method" [*, GET] used by plugins: plugin1, plugin2\n\n',
        ),
      },
    ]);
    expect(observations[9]!.routed).toEqual([
      handled("plugin2"),
      notFound,
      handled("plugin1"),
      notFound,
      handled("plugin1"),
      notFound,
      { status: 403, body: null },
    ]);
    expect(observations[10]!.logs).toEqual([]);
    expect(observations[10]!.routed).toEqual([
      handled("plugin1"),
      notFound,
      handled("plugin2", { name: "name" }),
    ]);
    expect(observations[11]!.logs).toEqual([]);
    expect(observations[11]!.routed).toEqual([
      handled("plugin1"),
      handled("plugin1", { segment: "part" }),
      notFound,
      notFound,
      handled("plugin1", { item: "one/two" }),
      handled("plugin1"),
      handled("plugin1", { item: "one/two" }),
      handled("plugin1", { suffix: "fixed" }),
    ]);
    expect(observations[12]!.logs).toEqual([]);
    expect(observations[12]!.routed).toEqual([
      handled("plugin1", { part: "value" }),
      notFound,
      handled("plugin1", { _: "value/tail" }),
    ]);
    expect(observations[13]!.logs).toEqual([]);
    expect(observations[13]!.routed).toEqual([handled("plugin1", { part: "value" })]);
    const lowEntropy = {
      level: "warn",
      message:
        "[better-auth] Warning: your BETTER_AUTH_SECRET appears low-entropy. Use a randomly generated secret for production.",
    };
    expect(observations[14]!.logs).toEqual(
      testMode
        ? []
        : [
            {
              level: "warn",
              message:
                "[better-auth] Warning: your BETTER_AUTH_SECRET should be at least 32 characters long for adequate security. Generate one with `npx auth secret` or `openssl rand -base64 32`.",
            },
            lowEntropy,
          ],
    );
    expect(observations[15]!.logs).toEqual(testMode ? [] : [lowEntropy]);
    expect(observations[16]!.logs).toEqual([
      {
        level: "warn",
        message:
          "[better-auth] Warning: the current secret (version 27) should be at least 32 characters long for adequate security.",
      },
      {
        level: "warn",
        message:
          "[better-auth] Warning: the current secret appears low-entropy. Use a randomly generated secret for production.",
      },
    ]);
    expect(observations[17]!.logs).toEqual([]);
    expect(observations[17]!.routed).toEqual([
      handled("plugin2", { code: "42" }),
      handled("plugin1", { value: "hello" }),
      handled("plugin2"),
      handled("plugin1", { file: "main.bundle", ext: "js" }),
      notFound,
      handled("plugin1", { "0": "first" }),
      handled("plugin1", { "0": "" }),
      handled("plugin1", { "0": "part", "1": "412" }),
      handled("plugin2"),
      handled("plugin2", { locale: "en-US" }),
      handled("plugin2"),
      notFound,
      handled("plugin3"),
      notFound,
      handled("plugin3"),
      handled("plugin3", { code: "42" }),
      notFound,
      handled("plugin3", { word: "catalog" }),
      notFound,
      notFound,
      handled("plugin3", { "0": "xx" }),
    ]);
    expect(observations[18]!.logs).toEqual([]);
    expect(observations[18]!.routed).toEqual([
      handled("plugin1", { value: "42" }),
      handled("plugin1", { value: "orange" }),
    ]);
    function middleware(pattern: string, params = {}) {
      return { owner: "plugin1", pattern: "/diagnostic/middleware/" + pattern, params };
    }
    expect(observations[18]!.middlewareHits).toEqual([
      middleware("**", { _: "42" }),
      middleware(":word", { word: "42" }),
      middleware("{:other}?", { other: "42" }),
      middleware(":digits(\\d+)", { digits: "42" }),
      middleware("42"),
      middleware("**", { _: "orange" }),
      middleware(":word", { word: "orange" }),
      middleware("{:other}?", { other: "orange" }),
    ]);
    expect(observations[19]!.logs).toEqual([]);
    expect(observations[19]!.routed).toEqual([handled("plugin1", { _: "diagnostic/unmatched" })]);
    expect(observations[20]!.logs).toEqual([
      {
        level: "error",
        message: expect.stringContaining(
          '  - "/diagnostic/compete" [GET] used by plugins: plugin1, plugin2\n\n',
        ),
      },
    ]);
    expect(observations[20]!.routed).toEqual([
      notFound,
      handled("plugin2"),
      notFound,
      handled("plugin3"),
      notFound,
      { status: 200, body: { ok: true } },
      notFound,
      notFound,
    ]);
    expect(observations[20]!.direct).toEqual([
      { key: "moved", body: { owner: "plugin2", params: {} } },
      { key: "competitor", body: { owner: "plugin1", params: {} } },
      { key: "private", body: { owner: "plugin2", params: {} } },
      { key: "getSession", body: { owner: "plugin3", params: {} } },
      { key: "ok", body: { ok: true } },
      { key: "alternateOk", body: { owner: "plugin3", params: {} } },
    ]);
    expect(observations[20]!.documented).toEqual([
      "/get-session",
      "/diagnostic/deprecated",
      "/diagnostic/retired",
      "/diagnostic/compete",
    ]);
    expect(observations[21]!.routed).toEqual([handled("plugin3")]);
    const publishedErrors = [
      { key: "listPasskeys", status: 401 },
      { key: "expoAuthorizationProxy", status: 400 },
      { key: "verifyApiKey", status: 400 },
      { key: "getToken", status: 401 },
    ];
    const publishedHttp = [
      { status: 401, body: null },
      { status: 400, body: null },
      { status: 401, body: null },
    ];
    expect(observations[22]!.routed).toEqual(publishedHttp);
    expect(observations[22]!.direct).toEqual(publishedErrors);
    expect(observations[23]!.routed).toEqual([
      notFound,
      notFound,
      notFound,
      handled("plugin1"),
      handled("plugin1"),
      handled("plugin1"),
    ]);
    expect(observations[23]!.direct).toEqual(
      publishedErrors.map(({ key }) => ({ key, body: { owner: "plugin1", params: {} } })),
    );
    expect(observations[24]!.routed).toEqual([...publishedHttp, notFound, notFound, notFound]);
    expect(observations[24]!.direct).toEqual(publishedErrors);
    expect(observations[25]!.routed).toEqual([{ status: 401, body: null }, handled("plugin1")]);
    expect(observations[25]!.direct).toEqual([
      { key: "getJwks", body: { owner: "plugin1", params: {} } },
      { key: "getToken", status: 401 },
    ]);
    const reference = { reference: true, before: null, after: null };
    expect(observations[26]!.routed).toEqual([
      handled("plugin1"),
      { status: 200, body: { ...reference, before: "yes", after: "yes" } },
    ]);
    expect(observations[26]!.direct).toEqual([
      { key: "generateOpenAPISchema", body: { owner: "plugin1", params: {} } },
      { key: "openAPIReference", body: reference },
    ]);
    expect(observations[26]!.referenceHookPhases).toEqual(["before", "after", "before", "after"]);
    expect(observations[27]!.direct).toEqual([
      { key: "bad", body: { owner: "plugin1", params: {} } },
      { key: "valid", body: { owner: "plugin1", params: {} } },
    ]);
    expect(observations[28]!.direct).toEqual([
      { key: "valid", body: { owner: "plugin1", params: {} } },
    ]);
    expect(observations[29]!.direct).toEqual([
      { key: "bad", body: { owner: "plugin2", params: {} } },
    ]);
    expect(observations[29]!.routed).toEqual([handled("plugin2")]);
    const captures = [
      {
        params: { "0": "9", z: "first", a: "alpha", tail: "last" },
        paramKeys: ["0", "1", "z", "a", "tail"],
      },
      {
        params: { "0": "9", "1": "present", z: "first", a: "alpha", tail: "last" },
        paramKeys: ["0", "1", "z", "a", "tail"],
      },
      { params: { "1": "7" }, paramKeys: ["0", "1"] },
      { params: { "0": "letters", "1": "7" }, paramKeys: ["0", "1"] },
    ];
    expect(observations[30]!.routed).toEqual(
      captures.map((capture) => ({ status: 200, body: { owner: "plugin1", ...capture } })),
    );
    expect(observations[30]!.middlewareHits).toEqual(
      captures.map((capture, index) => ({
        owner: "plugin1",
        pattern:
          index < 2
            ? "/diagnostic/keys/:z/([0-9]+)-:a/:tail/*"
            : "/diagnostic/keys/optional/([a-z]+)?([0-9]+)",
        ...capture,
      })),
    );
    expect(observations[31]!.routed).toEqual([
      handled("plugin1"),
      notFound,
      handled("plugin1", { name: "present" }),
      handled("plugin1", { name: "present" }),
    ]);
    expect(observations[31]!.middlewareHits).toEqual([
      { owner: "plugin1", pattern: "/diagnostic/braces/{literal}", params: {} },
      {
        owner: "plugin1",
        pattern: "/diagnostic/braces/value/{:name}",
        params: { name: "present" },
      },
    ]);
    return observations;
  },
);
