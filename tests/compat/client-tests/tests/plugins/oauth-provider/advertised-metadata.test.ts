import { APIError } from "better-auth/api";
import { expect } from "vitest";

import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const source = "packages/oauth-provider/src/metadata.test.ts";
const hash = "e9eeb4a9b89a5ff3b655ef9a51a34fbe411325a9b5e2736754a659bbc662cb81";
const suite = "oauth metadata";
const control = "/__test/server-api/oauth-provider-discovery";
const baseClaims = [
  "sub",
  "iss",
  "aud",
  "exp",
  "iat",
  "sid",
  "scope",
  "azp",
  "name",
  "picture",
  "given_name",
  "family_name",
  "email",
  "email_verified",
];
const confidential = ["client_secret_basic", "client_secret_post", "private_key_jwt"];
const dpop = ["EdDSA", "ES256", "ES512", "PS256", "RS256"];
const cases = (
  await Promise.all([
    selectedPinnedTests(
      source,
      hash,
      [suite],
      [
        "should get openid, equivalent auth server",
        "should not have an openid-configuration, has auth server configuration",
        "advertises back-channel logout as unsupported when the jwt plugin is disabled",
        "should not provide dynamic client registration endpoint when disabled",
        "should not provide dynamic client registration endpoint when undefined",
        "should utilize advertised metadata fields",
        "should explicitly advertise unsupported request object parameters",
        "should advertise the unspecified ACR value by default",
        "should advertise custom claims",
        "should use the remoteJwks url",
        "should support disableJwtPlugin",
      ],
    ),
    selectedPinnedTests(
      source,
      hash,
      [suite, "advertisedMetadata.token_endpoint_auth_methods_supported"],
      [
        'should advertise "none" for protected registration when the list includes it, without opening dynamic client registration',
        "should list exactly the configured methods, in order",
        'should omit "none" when the list leaves it out, even with unauthenticated client registration or a contributed clientDiscovery',
        "should keep deriving public-client support from registration when unset",
        'should keep advertising "none" for a contributed clientDiscovery when unset',
        "should reject a method the server does not support when building metadata",
        "should accept a method contributed by an extension",
      ],
    ),
  ])
).flat();

const jwt = (options?: unknown) => ({ kind: "jwt", options });
const oauth = (options: object = {}) => ({
  kind: "oauth",
  options: { loginPage: "/login", consentPage: "/consent", ...options },
});
type Result =
  | { ready: true; document: unknown }
  | { ready: false; phase: string; error?: string; status?: number };

for (const test of cases) {
  compatScenario(test.name, async (ctx) => {
    const results: unknown[] = [];
    await test.run({
      expect,
      baseURL: `${ctx.baseURL}/api/auth`,
      baseClaims,
      confidential,
      DPOP_SIGNING_ALGORITHMS: dpop,
      APIError,
      clientDiscovery: { id: "metadata-fixture", matches: () => false, resolve: async () => null },
      async createTestInstance(options?: {
        jwtConfig?: unknown;
        oauthProviderConfig?: { disableJwtPlugin?: boolean };
      }) {
        const oauthOptions = options?.oauthProviderConfig;
        const plugins = [oauth({ allowDynamicClientRegistration: true, ...oauthOptions })];
        const configured = oauthOptions?.disableJwtPlugin
          ? plugins
          : [...plugins, jwt(options?.jwtConfig)];
        const probe = async (probe: string) => {
          const response = await ctx.rawRequest({
            path: control,
            method: "POST",
            json: { startup: { plugins: configured, probe } },
          });
          expect(response.status).toBe(200);
          const result = response.body as Result;
          results.push(result);
          if (!result.ready) {
            if (result.status === 404) throw new APIError("NOT_FOUND");
            if (result.status === 401) throw new APIError("UNAUTHORIZED");
            throw new Error(result.error);
          }
          return result.document;
        };
        return {
          auth: {
            api: {
              getOAuthServerConfig: () => probe("oauth"),
              getOpenIdConfig: () => probe("openid"),
              registerOAuthClient: () => probe("register"),
            },
          },
        };
      },
    });
    return ctx.snapshot(results);
  });
}

const startupCases = [
  {
    title: "should reject an empty list at startup",
    group: "advertisedMetadata.token_endpoint_auth_methods_supported",
    options: { advertisedMetadata: { token_endpoint_auth_methods_supported: [] } },
  },
  {
    title: "should reject duplicate methods at startup",
    group: "advertisedMetadata.token_endpoint_auth_methods_supported",
    options: {
      advertisedMetadata: {
        token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "none"],
      },
    },
  },
  {
    title: "should fail if advertised scope invalid",
    options: { advertisedMetadata: { scopes_supported: ["create:test"] } },
  },
  {
    title: "should fail if requireOpenId is set without the openid scope",
    options: { scopes: ["profile", "email"], requireOpenId: true },
  },
];
for (const { title, group, options } of startupCases) {
  const [test] = await selectedPinnedTests(source, hash, group ? [suite, group] : [suite], [title]);
  if (!test) throw new Error(`Missing pinned startup case ${title}`);
  compatScenario(test.name, async (ctx) => {
    const startup = { baseURL: ctx.baseURL, plugins: [oauth(options), jwt()] };
    const response = await ctx.rawRequest({ path: control, method: "POST", json: { startup } });
    expect(response.status).toBe(200);
    const result = response.body as Result;
    await test.run({
      expect,
      authServerBaseUrl: ctx.baseURL,
      oauthProvider: oauth,
      jwt,
      getTestInstance: (supplied: unknown) => {
        expect(supplied).toEqual(startup);
        if (!result.ready) throw new Error(result.error);
      },
    });
    return ctx.snapshot(result);
  });
}

compatScenario(
  "OAuth Provider validates advertised metadata and pairwise secrets at the same phase",
  async (ctx) => {
    const methodKey = "token_endpoint_auth_methods_supported";
    const methodLabel = `advertisedMetadata.${methodKey}`;
    const configError = (error: string) => ({ ready: false as const, phase: "startup", error });
    const metadataError = (method: string) => ({
      ready: false as const,
      phase: "metadata",
      error: `${methodLabel} ${method} is not a supported token endpoint auth method`,
    });
    type Entry = {
      options: object;
      expected: { ready: false; phase: string; error: string } | { ready: true };
    };
    const entries: Entry[] = [
      {
        options: { advertisedMetadata: { [methodKey]: [] } },
        expected: configError(`${methodLabel} cannot be empty. Omit it to use the derived list.`),
      },
      {
        options: { advertisedMetadata: { [methodKey]: ["none", "private_key_jwt", "none"] } },
        expected: configError(`${methodLabel} lists none more than once`),
      },
      {
        options: {
          advertisedMetadata: { [methodKey]: ["client_secret_jwt", "client_secret_jwt"] },
        },
        expected: configError(`${methodLabel} lists client_secret_jwt more than once`),
      },
      {
        options: { advertisedMetadata: { [methodKey]: ["private_key_jwt", "unknown", "other"] } },
        expected: metadataError("unknown"),
      },
      { options: { advertisedMetadata: { [methodKey]: [""] } }, expected: metadataError("") },
      {
        options: { advertisedMetadata: { scopes_supported: ["email", "unknown", "another"] } },
        expected: configError("advertisedMetadata.scopes_supported unknown not found in scopes"),
      },
      {
        options: {
          requireOpenId: true,
          scopes: ["email"],
          advertisedMetadata: { scopes_supported: ["openid"] },
        },
        expected: configError("advertisedMetadata.scopes_supported openid not found in scopes"),
      },
      {
        options: { requireOpenId: true, scopes: ["email"] },
        expected: configError("requireOpenId requires openid in scopes"),
      },
    ];
    for (const [pattern, count] of [
      ["a", 31],
      ["a", 32],
      ["é", 16],
      ["é", 31],
      ["é", 32],
      ["😀", 8],
      ["😀", 15],
      ["😀", 16],
      ["😀a", 9],
      ["😀a", 11],
    ] as const) {
      const secret = pattern.repeat(count);
      entries.push({
        options: { pairwiseSecret: secret },
        expected:
          secret.length < 32
            ? configError(
                "pairwiseSecret must be at least 32 characters long for adequate HMAC-SHA256 security",
              )
            : { ready: true },
      });
    }
    const outcomes = [];
    for (const { options, expected } of entries) {
      const response = await ctx.rawRequest({
        path: control,
        method: "POST",
        json: { startup: { plugins: [oauth(options), jwt()], probe: "oauth" } },
      });
      expect(response.status).toBe(200);
      expect(response.body).toMatchObject(expected);
      outcomes.push(response.body);
    }
    return ctx.snapshot(outcomes);
  },
);

const [companionCase] = await selectedPinnedTests(
  source,
  hash,
  [suite, "advertisedMetadata.token_endpoint_auth_methods_supported"],
  ["should accept a method registered by another plugin through extendOAuthProvider"],
);
if (!companionCase) throw new Error("Missing pinned OAuth companion metadata case");

type Contribution = {
  method: string;
  assertionTypes?: string[];
  discovery?: boolean;
  repeated?: boolean;
};
const companion = (extensions: Contribution[], id = "metadata-companion") => ({
  kind: "companion",
  id,
  extensions,
});

compatScenario(companionCase.name, async (ctx) => {
  const observations: unknown[] = [];
  await companionCase.run({
    expect,
    authServerBaseUrl: ctx.baseURL,
    oauthProvider: oauth,
    jwt,
    extendOAuthProvider(
      extensions: Contribution[],
      configuration: { clientAuthentication: Record<string, { assertionTypes?: string[] }> },
    ) {
      for (const [method, strategy] of Object.entries(configuration.clientAuthentication)) {
        extensions.push({ method, assertionTypes: strategy.assertionTypes });
      }
    },
    async getTestInstance(options: {
      baseURL: string;
      plugins: { id?: string; init?: (extensions: Contribution[]) => void }[];
    }) {
      const plugins = options.plugins.map((plugin) => {
        if (!plugin.init) return plugin;
        const extensions: Contribution[] = [];
        plugin.init(extensions);
        return companion(extensions, plugin.id);
      });
      return {
        auth: {
          api: {
            async getOpenIdConfig() {
              const startup = { ...options, plugins, probe: "openid" };
              const response = await ctx.rawRequest({
                path: control,
                method: "POST",
                json: { startup },
              });
              expect(response.status).toBe(200);
              const result = response.body as Result;
              expect(result.ready, JSON.stringify(result)).toBe(true);
              if (!result.ready) throw new Error(result.error);
              observations.push(result.document);
              return result.document;
            },
          },
        },
      };
    },
  });
  return ctx.snapshot(observations);
});

compatScenario(
  "OAuth Provider registers companion discovery and rejects conflicts in either plugin order",
  async (ctx) => {
    const provider = oauth();
    const jwtPlugin = jwt();
    const extension = {
      method: "companion_assertion",
      assertionTypes: ["urn:fixture:companion"],
      discovery: true,
      repeated: true,
    };
    const contribution = companion([extension]);
    const observation = [];
    for (const plugins of [
      [contribution, provider, jwtPlugin],
      [provider, jwtPlugin, contribution],
    ]) {
      const response = await ctx.rawRequest({
        path: control,
        method: "POST",
        json: { startup: { plugins, probe: "openid" } },
      });
      expect(response.status).toBe(200);
      expect(response.body).toMatchObject({
        ready: true,
        document: {
          companion_discovery: true,
          token_endpoint_auth_methods_supported: ["none", ...confidential, "companion_assertion"],
        },
      });
      observation.push(response.body);
    }
    const conflicting = oauth({
      extensions: [
        {
          clientAuthentication: {
            companion_assertion: { assertionTypes: ["urn:fixture:configured"] },
          },
        },
      ],
    });
    const error =
      'OAuth Provider extensions register token_endpoint_auth_method "companion_assertion" more than once. Extension contributions must be disjoint.';
    for (const plugins of [
      [contribution, conflicting, jwtPlugin],
      [conflicting, jwtPlugin, contribution],
    ]) {
      const response = await ctx.rawRequest({
        path: control,
        method: "POST",
        json: { startup: { plugins } },
        expectedJson: { ready: false, error },
      });
      expect(response.status).toBe(200);
      observation.push(response.body);
    }
    const missing = await ctx.rawRequest({
      path: control,
      method: "POST",
      json: { startup: { plugins: [contribution] } },
      expectedJson: {
        ready: false,
        error: "extendOAuthProvider requires the oauth-provider plugin.",
      },
    });
    expect(missing.status).toBe(200);
    return ctx.snapshot(observation);
  },
);
