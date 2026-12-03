import { beforeAll, expect, vi } from "vitest";
import { z } from "zod";

import {
  DiscoveryError,
  type DiscoveryObservation,
  type DiscoveryProbe,
  observeDiscoveryUtility,
} from "../../../../reference-server/fixtures/sso-discovery-utilities";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const path = "packages/sso/src/oidc/discovery.test.ts";
const digest = "4a386042ad3aec744864c58d10d78027e914013962cbecd7d27af699a32a8f05";
const groups = {
  computeDiscoveryUrl: [
    "should compute discovery URL from issuer without trailing slash",
    "should compute discovery URL from issuer with trailing slash",
    "should handle issuer with path",
    "should handle issuer with path and trailing slash",
  ],
  normalizeUrl: [
    "should return endpoint unchanged if already absolute",
    "should return endpoint as an absolute url",
    "should reject invalid endpoint urls",
    "should reject urls with unsupported protocols",
  ],
  normalizeDiscoveryUrls: [
    "should return the document unchanged if all urls are already absolute",
    "should resolve all required discovery urls relative to the issuer",
    "should resolve all discovery urls relative to the issuer",
    "should reject on invalid discovery urls",
    "should reject with discovery_untrusted_origin code on untrusted discovery urls",
  ],
  validateDiscoveryUrl: [
    "should accept valid HTTPS URL",
    "should accept valid HTTP URL",
    "should reject invalid URL",
    "should reject non-HTTP protocols",
    "should throw DiscoveryError with discovery_invalid_url code for invalid URL",
    "should throw DiscoveryError with discovery_invalid_url code for non-HTTP protocol",
    "should throw DiscoveryError with discovery_untrusted_origin code for untrusted origins",
  ],
  needsRuntimeDiscovery: [
    "should return true for undefined config",
    "should return true for empty config",
    "should return true if tokenEndpoint is missing",
    "should return true if jwksEndpoint is missing",
    "should return false if tokenEndpoint, jwksEndpoint and authorizationEndpoint are all present",
    "should return true if authorizationEndpoint is missing",
  ],
  selectTokenEndpointAuthMethod: [
    "should return existing config value if provided",
    "should prefer client_secret_basic when both are supported",
    "should use client_secret_post if only that is supported",
    "should select private_key_jwt when it is the only supported method",
    "should select private_key_jwt when only tls_client_auth and private_key_jwt are supported",
    "should default to client_secret_basic if not specified in discovery",
    "should default to client_secret_basic for empty array",
    "should preserve explicit private_key_jwt when passed as existing",
    "should prefer client_secret_basic over private_key_jwt when both are supported",
  ],
  validateDiscoveryDocument: [
    "should accept valid discovery document",
    "should accept discovery document with only required fields",
    "should throw discovery_incomplete for missing issuer",
    "should throw discovery_incomplete for missing authorization_endpoint",
    "should throw discovery_incomplete for missing token_endpoint",
    "should throw discovery_incomplete for missing jwks_uri",
    "should list all missing fields",
    "should throw issuer_mismatch when issuer doesn't match",
  ],
};
const cases = (
  await Promise.all([
    ...Object.entries(groups).map(([group, titles]) =>
      selectedPinnedTests(path, digest, ["OIDC Discovery", group], titles),
    ),
    selectedPinnedTests(
      path,
      digest,
      ["OIDC Discovery", "validateDiscoveryDocument", "trailing slash issuer mismatches"],
      [
        "should reject a trailing slash mismatch in the discovered issuer",
        "should reject a trailing slash mismatch in the configured issuer",
      ],
    ),
  ])
).flat();
const issuer = "https://idp.example.com";
type Document = Extract<DiscoveryProbe, { operation: "select" }>["document"];
type Method = Extract<DiscoveryProbe, { operation: "select" }>["existing"];
type Config = Extract<DiscoveryProbe, { operation: "needs" }>["config"];
const discoveryEndpoints = [
  "authorization_endpoint",
  "token_endpoint",
  "jwks_uri",
  "userinfo_endpoint",
  "revocation_endpoint",
  "end_session_endpoint",
  "introspection_endpoint",
] as const;

function bindings(read: typeof observeDiscoveryUtility) {
  const observe = (probe: DiscoveryProbe) => {
    const result = read(probe);
    if (result !== null && typeof result === "object") {
      if ("error" in result) {
        const { code, message, details } = result.error;
        throw new DiscoveryError(code, message, details);
      }
      return result.document;
    }
    return result;
  };
  const createMockDiscoveryDocument = (overrides: Partial<Document> = {}): Document => ({
    issuer,
    authorization_endpoint: issuer + "/oauth2/authorize",
    token_endpoint: issuer + "/oauth2/token",
    jwks_uri: issuer + "/.well-known/jwks.json",
    userinfo_endpoint: issuer + "/userinfo",
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
    scopes_supported: ["openid", "profile", "email", "offline_access"],
    response_types_supported: ["code", "token", "id_token"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    claims_supported: ["sub", "name", "email", "email_verified"],
    ...overrides,
  });
  return {
    issuer,
    expect,
    DiscoveryError,
    createMockDiscoveryDocument,
    isTrustedOrigin: vi.fn().mockReturnValue(true),
    computeDiscoveryUrl: (issuer: string) => observe({ operation: "compute", issuer }),
    normalizeUrl: (field: string, endpoint: string, issuer: string) =>
      observe({ operation: "normalize", field, endpoint, issuer }),
    normalizeDiscoveryUrls: (
      document: Document,
      issuer: string,
      isTrusted: (url: string) => boolean,
    ) => {
      const denied = discoveryEndpoints.flatMap((field) => {
        const endpoint = document[field];
        if (!endpoint) return [];
        let url: string;
        try {
          url = new URL(endpoint, issuer).href;
        } catch {
          return [];
        }
        return isTrusted(url) ? [] : [url];
      });
      return observe({ operation: "normalize-document", document, issuer, denied });
    },
    needsRuntimeDiscovery: (config?: Config) => observe({ operation: "needs", config }),
    selectTokenEndpointAuthMethod: (document: Document, existing?: Method) =>
      observe({ operation: "select", document, existing }),
    validateDiscoveryUrl: (endpoint: string, isTrustedOrigin: (url: string) => boolean) =>
      observe({ operation: "validate-url", endpoint, trusted: isTrustedOrigin(endpoint) }),
    validateDiscoveryDocument: (document: Document, issuer: string) =>
      observe({ operation: "validate", document, issuer }),
  };
}

const probes = new Map<string, { probe: DiscoveryProbe; expected: DiscoveryObservation }>();
beforeAll(async () => {
  const collect = bindings((probe) => {
    const expected = observeDiscoveryUtility(probe);
    probes.set(JSON.stringify(probe), { probe, expected });
    return expected;
  });
  for (const test of cases) await test.run(collect, { record: false });
});

async function compareProbes(
  ctx: ScenarioContext,
  inputs: { probe: DiscoveryProbe; expected: DiscoveryObservation }[],
) {
  return (await assertExactJsonModel(
    z.json().parse(inputs.map(({ expected }) => expected)),
    async () => {
      const response = await ctx.actor().fetch("/__test/server-api/sso", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          action: "discovery-utilities",
          probes: inputs.map(({ probe }) => probe),
        }),
      });
      expect(response.status).toBe(200);
      return response;
    },
  )) as DiscoveryObservation[];
}

compatScenario(
  "the pinned OIDC discovery utility assertions pass for both runtimes",
  async (ctx) => {
    const inputs = [...probes.values()];
    const values = await compareProbes(ctx, inputs);
    const observed = new Map(
      inputs.map(({ probe }, index) => [JSON.stringify(probe), values[index]!]),
    );
    const bound = bindings((probe) => {
      const value = observed.get(JSON.stringify(probe));
      if (value === undefined) throw new Error("Missing observed OIDC discovery utility result");
      return value;
    });
    for (const test of cases) await test.run(bound);
  },
);

compatScenario(
  "OIDC discovery utilities match endpoint normalization and truthiness",
  async (ctx) => {
    const inputs: DiscoveryProbe[] = [];
    const values = [undefined, null, false, true, 0, 1, "", "https://idp.example.test", [], {}];
    for (const tokenEndpoint of values) {
      for (const authorizationEndpoint of values) {
        for (const jwksEndpoint of values) {
          inputs.push({
            operation: "needs",
            config: { tokenEndpoint, authorizationEndpoint, jwksEndpoint } as Config,
          });
        }
      }
    }
    const issuers = [
      "https://idp.example.test",
      "https://idp.example.test/",
      "https://idp.example.test/base",
      "https://idp.example.test/base/",
      "https://idp.example.test/base///",
      "http://idp.example.test:8080/a?query#fragment",
      "https://bücher.example.test/base",
      "https://name@idp.example.test/base",
      "https://[2001:db8::1]/base",
      "invalid issuer",
      "ftp://idp.example.test",
    ];
    const endpoints = [
      "/token",
      "token",
      "./token",
      "../token",
      "%2e%2e/token",
      "",
      "?#fragment",
      "https://another.example.test/path",
      "http:another.example.test",
      "ftp://another.example.test",
      "//another.example.test/path",
      "\\another.example.test/path",
      "/\\another.example.test:bad/path",
      "/path with spaces",
      "/café",
      "  /token  ",
      "#fragment",
      "?x=1",
      "/../../token",
      "\t/token\n",
    ];
    for (const issuer of issuers) {
      for (const endpoint of endpoints) {
        inputs.push({ operation: "normalize", field: "token_endpoint", issuer, endpoint });
      }
    }
    await compareProbes(
      ctx,
      inputs.map((probe) => ({ probe, expected: observeDiscoveryUtility(probe) })),
    );
  },
);

compatScenario(
  "standalone OIDC discovery keeps advertised and configured metadata",
  async (ctx) => {
    const actor = ctx.actor();
    const control = (input: Record<string, unknown>) =>
      actor.fetch("/__test/server-api/sso", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(input),
      });
    const peer = await control({ action: "idp", discoveryCase: "scope-metadata" });
    expect(peer.status).toBe(200);
    const { base } = (await peer.json()) as { base: string };
    const endpoint = base + "/.well-known/openid-configuration";
    const expected = {
      issuer: base,
      discoveryEndpoint: endpoint,
      authorizationEndpoint: base + "/authorize",
      tokenEndpoint: base + "/token",
      jwksEndpoint: base + "/jwks",
      userInfoEndpoint: base + "/userinfo",
      tokenEndpointAuthentication: "private_key_jwt",
      scopesSupported: ["openid", "profile", "email"],
    };
    const defaults = await control({ action: "discover-oidc", options: { issuer: base } });
    expect(defaults.status).toBe(200);
    expect(await defaults.json()).toEqual(expected);
    const existingConfig = {
      discoveryEndpoint: base + "/unused",
      tokenEndpoint: base + "/replacement-token",
      tokenEndpointAuthentication: "client_secret_post",
      scopesSupported: ["openid"],
    };
    const overridden = await control({
      action: "discover-oidc",
      options: { issuer: base, discoveryEndpoint: endpoint, existingConfig },
    });
    expect(overridden.status).toBe(200);
    expect(await overridden.json()).toEqual({ ...expected, ...existingConfig });
  },
);

compatScenario("standalone OIDC discovery keeps the original response diagnostics", async (ctx) => {
  const actor = ctx.actor();
  const control = (input: Record<string, unknown>) =>
    actor.fetch("/__test/server-api/sso", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(input),
    });
  const peer = await control({ action: "idp" });
  const { base } = (await peer.json()) as { base: string };
  const endpoint = base + "/.well-known/openid-configuration";
  for (const [discoveryCase, code, message, fields] of [
    ["not-found", "discovery_not_found", "Discovery endpoint not found", { status: 404 }],
    ["timeout", "discovery_timeout", "Discovery request timed out", { timeout: 10000 }],
    [
      "unavailable",
      "discovery_unexpected_error",
      "Unexpected discovery error: Service Unavailable",
      { status: 503, statusText: "Service Unavailable" },
    ],
    [
      "malformed",
      "discovery_invalid_json",
      "Discovery endpoint returned invalid JSON",
      { bodyPreview: "{" },
    ],
    ["empty", "discovery_invalid_json", "Discovery endpoint returned an empty response", {}],
  ] as const) {
    expect((await control({ action: "idp", discoveryCase })).status).toBe(200);
    const response = await control({ action: "discovery-fetch-diagnostic", endpoint });
    expect(response.status, discoveryCase).toBe(200);
    expect(await response.json(), discoveryCase).toEqual({
      error: { code, message, details: { url: endpoint, ...fields } },
    });
  }
  expect((await control({ action: "idp", discoveryCase: "redirect" })).status).toBe(200);
  const redirected = await control({ action: "discovery-fetch-diagnostic", endpoint });
  expect(redirected.status).toBe(200);
  expect(await redirected.json()).toEqual({
    error: {
      code: "oidc_endpoint_redirect",
      message:
        "The discoveryEndpoint (" +
        endpoint +
        ") returned an HTTP 302 redirect. Configure the final OIDC endpoint URL instead of a redirecting URL.",
      details: {
        endpoint: "discoveryEndpoint",
        url: endpoint,
        status: 302,
        location: "/authorize",
      },
    },
  });
});
