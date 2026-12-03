import { BetterAuthError } from "@better-auth/core/error";
import { expect } from "vitest";

import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const metadataSource = "packages/oauth-provider/src/metadata.test.ts";
const metadataHash = "e9eeb4a9b89a5ff3b655ef9a51a34fbe411325a9b5e2736754a659bbc662cb81";
const path = "/__test/oauth-provider/resource-metadata";
const validResource = "https://myapi.example.com";
const signingAlgorithms = ["EdDSA", "ES256", "ES512", "PS256", "RS256"];

function snapshotMetadata(ctx: ScenarioContext, observations: unknown[]) {
  const normalizeUrl = (url: string) =>
    url === ctx.baseURL || url.startsWith(`${ctx.baseURL}/`)
      ? url.slice(ctx.baseURL.length) || "/"
      : url;
  return ctx.snapshot(
    observations.map((result) => {
      const { document } = result as {
        document?: { resource: string; authorization_servers?: string[] };
      };
      if (!document) return result;
      return {
        document: {
          ...document,
          resource: normalizeUrl(document.resource),
          ...(document.authorization_servers && {
            authorization_servers: document.authorization_servers.map(normalizeUrl),
          }),
        },
      };
    }),
  );
}
const tests = await selectedPinnedTests(
  metadataSource,
  metadataHash,
  ["oauth resource metadata"],
  [
    "should provide resource discovery configuration",
    "should allow overwriting any field",
    "should not support 'openid' scope",
    "should pass with supported scopes",
    "should fail unsupported scope",
    "should pass with externally available scopes",
  ],
);

for (const test of tests) {
  compatScenario(test.name, async (ctx) => {
    const observations: unknown[] = [];
    const expectedError = test.name.endsWith("should not support 'openid' scope")
      ? "Only the Auth Server should utilize the openid scope"
      : test.name.endsWith("should fail unsupported scope")
        ? 'Unsupported scope write:posts. If external, please add to "externalScopes"'
        : undefined;
    await test.run({
      expect,
      BetterAuthError,
      validResource,
      DPOP_SIGNING_ALGORITHMS: signingAlgorithms,
      authServerBaseUrl: ctx.baseURL,
      authClient: {
        async getProtectedResourceMetadata(
          overrides: object,
          options?: { externalScopes: string[] },
        ) {
          const response = await ctx.rawRequest({
            path,
            method: "POST",
            json: { mode: "default", overrides, ...options },
          });
          expect(response.status).toBe(200);
          const output = response.body as {
            document?: unknown;
            error?: string;
            configuration?: boolean;
          };
          expect(output.error).toBe(expectedError);
          if (expectedError === undefined) {
            expect(output.document).toEqual(
              expect.objectContaining({ resource: expect.any(String) }),
            );
          }
          observations.push(output);
          if (output.error !== undefined) {
            throw output.configuration
              ? new BetterAuthError(output.error)
              : new Error(output.error);
          }
          return output.document;
        },
      },
    });
    return snapshotMetadata(ctx, observations);
  });
}

compatScenario(
  "Protected resource metadata derives defaults and keeps explicit fields",
  async (ctx) => {
    const base = `${ctx.baseURL}/api/auth`;
    const dpop = { dpop_signing_alg_values_supported: signingAlgorithms };
    const observations: unknown[] = [];
    const defaults: [
      string,
      {
        resource: string;
        authorization_servers: string[];
        dpop_signing_alg_values_supported: string[];
      },
    ][] = [
      ["base", { resource: base, authorization_servers: [base], ...dpop }],
      ["default", { resource: base, authorization_servers: [ctx.baseURL], ...dpop }],
      [
        "configured",
        {
          resource: base,
          authorization_servers: ["https://issuer.example.com/tenant/?keep=true"],
          dpop_signing_alg_values_supported: ["ES256"],
        },
      ],
      ["disabled", { resource: base, authorization_servers: [base], ...dpop }],
      [
        "empty-algorithms",
        { resource: base, authorization_servers: [base], dpop_signing_alg_values_supported: [] },
      ],
    ];
    for (const [mode, document] of defaults) {
      const response = await ctx.rawRequest({
        path,
        method: "POST",
        json: { mode },
        expectedJson: { document: document },
      });
      expect(response.status).toBe(200);
      observations.push(response.body);
    }
    const options = {
      resource: validResource,
      authorization_servers: [],
      scopes_supported: [],
      resource_name: "Fixture resource",
      bearer_methods_supported: ["header"],
      dpop_signing_alg_values_supported: ["ES512"],
      dpop_bound_access_tokens_required: false,
    };
    const overrides = await ctx.rawRequest({
      path,
      method: "POST",
      json: { mode: "configured", overrides: options },
      expectedJson: { document: options },
    });
    expect(overrides.status).toBe(200);
    observations.push(overrides.body);

    const dynamic = await ctx.rawRequest({
      path,
      method: "POST",
      json: { mode: "dynamic", overrides: { resource: validResource } },
      expectedJson: { document: { resource: validResource, ...dpop } },
    });
    expect(dynamic.status).toBe(200);
    observations.push(dynamic.body);
    const standaloneOptions = {
      resource: "urn:fixture:resource",
      authorization_servers: ["https://external.example.com"],
      scopes_supported: ["read:external"],
    };
    const standalone = await ctx.rawRequest({
      path,
      method: "POST",
      json: { mode: "standalone", overrides: standaloneOptions, externalScopes: ["read:external"] },
      expectedJson: { document: { ...dpop, ...standaloneOptions } },
    });
    expect(standalone.status).toBe(200);
    observations.push(standalone.body);
    return snapshotMetadata(ctx, observations);
  },
);

compatScenario("Protected resource metadata checks resource and scope error order", async (ctx) => {
  const cases: {
    mode: string;
    overrides?: object;
    externalScopes?: string[];
    error: string;
    configuration: boolean;
  }[] = [
    { mode: "standalone", error: "missing required resource", configuration: false },
    { mode: "dynamic", error: "missing required resource", configuration: false },
    {
      mode: "base",
      overrides: { resource: "", scopes_supported: ["openid"] },
      externalScopes: [],
      error: "missing required resource",
      configuration: false,
    },
    {
      mode: "default",
      overrides: { resource: validResource, scopes_supported: ["openid"] },
      externalScopes: [],
      error: "external scopes should not be provided with one authorization server",
      configuration: true,
    },
    {
      mode: "default",
      overrides: {
        resource: validResource,
        authorization_servers: [ctx.baseURL],
        scopes_supported: ["external"],
      },
      externalScopes: ["external"],
      error: "external scopes should not be provided with one authorization server",
      configuration: true,
    },
    {
      mode: "default",
      overrides: {
        resource: validResource,
        authorization_servers: [ctx.baseURL, "https://another.example.com"],
        scopes_supported: ["openid"],
      },
      externalScopes: ["openid"],
      error: "Only the Auth Server should utilize the openid scope",
      configuration: true,
    },
    {
      mode: "standalone",
      overrides: { resource: validResource, scopes_supported: ["read:posts"] },
      error: 'Unsupported scope read:posts. If external, please add to "externalScopes"',
      configuration: true,
    },
  ];
  const observations = [];
  for (const { error, configuration, ...input } of cases) {
    const response = await ctx.rawRequest({
      path,
      method: "POST",
      json: input,
      expectedJson: { error, configuration },
    });
    expect(response.status).toBe(200);
    observations.push(response.body);
  }
  return observations;
});
