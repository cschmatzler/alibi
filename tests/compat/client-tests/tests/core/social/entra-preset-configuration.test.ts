import { expect } from "vitest";

import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const tenantId = "12345678-1234-1234-1234-123456789012";
const pinned = await selectedPinnedTests(
  "packages/better-auth/src/plugins/generic-oauth/generic-oauth.test.ts",
  "8b169c4c0e562379d8614180f7224a3ed87278134b1b2c286d4e280339c225ae",
  ["oauth2", "Microsoft Entra ID Provider Helper"],
  [
    "should handle tenant ID as GUID",
    "rejects a missing tenant ID from an untyped runtime configuration",
  ],
);

const invalidTenant = {
  error:
    "The generic microsoftEntraId helper requires a concrete Microsoft Entra tenant GUID. Use the built-in Microsoft provider for common, organizations, or consumers.",
};

function microsoftAuthority(tenant: string) {
  const authority = `https://login.microsoftonline.com/${tenant}`;
  return {
    authorizationUrl: `${authority}/oauth2/v2.0/authorize`,
    tokenUrl: `${authority}/oauth2/v2.0/token`,
    discoveryUrl: `${authority}/v2.0/.well-known/openid-configuration`,
    requireIdTokenVerification: true,
  };
}

compatScenario(
  "Microsoft Entra preset canonicalizes tenant GUIDs and rejects non-tenant authorities",
  async (ctx) => {
    const tenants: (string | null)[] = [null, "", "common", "organizations", "consumers"];
    const expectedJson: Record<string, string | boolean>[] = tenants.map(() => invalidTenant);
    tenants.push(tenantId);
    expectedJson.push(microsoftAuthority(tenantId));
    for (let index = 0; index < 128; index++) {
      const hex = index.toString(16).padStart(3, "0");
      const guid = `abced${hex}-abcd-4abc-8def-ffffeeeedddd`;
      const valid = microsoftAuthority(guid);
      tenants.push(
        guid,
        guid.toUpperCase(),
        ` ${guid}`,
        `${guid}\n`,
        `${guid}/`,
        `{${guid}}`,
        guid.replaceAll("-", ""),
        guid.replace("abcd-4abc", "wxyz-4abc"),
      );
      expectedJson.push(valid, valid, ...Array.from({ length: 6 }, () => invalidTenant));
    }
    const response = await ctx.rawRequest({
      path: "/__test/generic-discovery/entra-tenants",
      method: "POST",
      json: tenants,
      expectedJson,
    });
    expect(response.status).toBe(200);
    const actual = response.body as (
      | typeof invalidTenant
      | ReturnType<typeof microsoftAuthority>
    )[];
    const results = new Map(tenants.map((tenant, index) => [tenant, actual[index]!]));
    await replayPinnedTests(pinned, {
      expect,
      tenantId,
      microsoftEntraId(options: { tenantId?: string }) {
        const observed = results.get(options.tenantId ?? null);
        if (!observed) throw new Error("Missing tenant probe result");
        if ("error" in observed) throw new Error(observed.error);
        return observed;
      },
    });
    return response.body;
  },
);
