import { beforeAll, expect } from "vitest";

import {
  type DiscoveryProbe,
  observeDiscoveryUtility,
} from "../../../../reference-server/fixtures/sso-discovery-utilities";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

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
  ],
};
const cases = (
  await Promise.all(
    Object.entries(groups).map(([group, titles]) =>
      selectedPinnedTests(path, digest, ["OIDC Discovery", group], titles),
    ),
  )
).flat();
const issuer = "https://idp.example.com";
type Document = Extract<DiscoveryProbe, { operation: "select" }>["document"];
type Method = Extract<DiscoveryProbe, { operation: "select" }>["existing"];
type Config = Extract<DiscoveryProbe, { operation: "needs" }>["config"];

function bindings(observe: typeof observeDiscoveryUtility) {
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
    createMockDiscoveryDocument,
    computeDiscoveryUrl: (issuer: string) => observe({ operation: "compute", issuer }),
    normalizeUrl: (field: string, endpoint: string, issuer: string) =>
      observe({ operation: "normalize", field, endpoint, issuer }),
    needsRuntimeDiscovery: (config?: Config) => observe({ operation: "needs", config }),
    selectTokenEndpointAuthMethod: (document: Document, existing?: Method) =>
      observe({ operation: "select", document, existing }),
    validateDiscoveryDocument: (document: Document, issuer: string) =>
      observe({ operation: "validate", document, issuer }),
  };
}

const probes = new Map<string, { probe: DiscoveryProbe; expected: string | boolean | null }>();
beforeAll(async () => {
  const collect = bindings((probe) => {
    const expected = observeDiscoveryUtility(probe);
    probes.set(JSON.stringify(probe), { probe, expected });
    return expected;
  });
  for (const test of cases) await test.run(collect, { record: false });
});

compatScenario(
  "the pinned OIDC discovery utility assertions pass for both runtimes",
  async (ctx) => {
    const inputs = [...probes.values()];
    const values = (await assertExactJsonModel(
      inputs.map(({ expected }) => expected),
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
    )) as (string | boolean | null)[];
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
