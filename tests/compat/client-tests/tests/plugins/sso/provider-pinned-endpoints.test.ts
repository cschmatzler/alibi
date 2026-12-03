import { Cookie } from "tough-cookie";
import { expect } from "vitest";

import { readPinnedSourceFile } from "../../../support/assurance/source";
import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const source = "packages/sso/src/providers.test.ts";
const hash = "94608c499e486a18f04c1b4ab08689c29726abd419886049430d5abbf32cc26d";
const suite = "SSO provider read endpoints";
const pinnedTests = (
  await Promise.all([
    selectedPinnedTests(
      source,
      hash,
      [suite, "GET /sso/providers"],
      [
        "should return 401 when not authenticated",
        "should return empty list when no providers exist",
        "should return providers for org admin when org plugin enabled",
        "should return providers for org owner",
        "should not return org providers to non-admin members",
        "should return provider with organizationId when org plugin is disabled if user owns it",
        "should require org admin access for user-owned provider with organizationId when org plugin enabled",
      ],
    ),
    selectedPinnedTests(
      source,
      hash,
      [suite, "GET /sso/get-provider"],
      [
        "should return 401 when not authenticated",
        "should return 404 when provider not found",
        "should return 403 when user does not own provider",
        "should return sanitized SAML provider details",
        "should return sanitized OIDC provider with masked clientId",
        "should not leak clientSecret in response",
        "should allow access to provider with organizationId when org plugin is disabled if user owns it",
        "should require org admin access for user-owned provider with organizationId when org plugin enabled",
      ],
    ),
    selectedPinnedTests(
      source,
      hash,
      [suite, "sanitization"],
      [
        "should not expose raw certificate PEM",
        "should mask short clientId with just asterisks",
        "should handle certificate parse errors gracefully",
        "should report idpMetadata.cert array as multiple parsed certificates",
        "should prefer idpMetadata.cert over top-level cert in the sanitized response",
      ],
    ),
    selectedPinnedTests(
      source,
      hash,
      [suite, "POST /sso/update-provider"],
      [
        "should return 401 when not authenticated",
        "should return 404 when provider not found",
        "should return 403 when user does not own provider",
        "should update domain and reset domainVerified to false",
        "should perform partial update on SAML provider",
        "should perform partial update on OIDC provider",
        "should update issuer",
        "should return 400 when issuer is invalid URL",
        "should return 400 when no fields provided",
        "should allow org admin to update org provider",
        "should return 403 when org member tries to update org provider",
        "should return 400 when trying to update SAML config for OIDC provider",
        "should return 400 when trying to update OIDC config for SAML provider",
      ],
    ),
    selectedPinnedTests(
      source,
      hash,
      [suite, "POST /sso/delete-provider"],
      [
        "should return 401 when not authenticated",
        "should return 404 when provider not found",
        "should return 403 when user does not own provider",
        "should delete provider successfully",
        "should allow org admin to delete org provider",
        "should return 403 when org member tries to delete org provider",
      ],
    ),
    selectedPinnedTests(
      source,
      hash,
      [suite, "POST /sso/register"],
      [
        "should reject registration from non-admin org members",
        "should allow registration from org admins",
        "should reject registration when user is not a member of the organization",
      ],
    ),
  ])
).flat();

const issuer = "https://idp.example.com";
const domain = "example.com";
const certificate = `MIIDXTCCAkWgAwIBAgIJAJC1HiIAZAiUMA0Gcm9markup
temporary cert for testing`;

const pinnedSource = await readPinnedSourceFile(source, hash);
const certificateBindings = Object.fromEntries(
  ["ROTATION_CERT_1", "ROTATION_CERT_2"].map((name) => {
    const value = new RegExp(`const ${name} = \x60([^\x60]+)\x60;`).exec(pinnedSource)?.[1];
    if (!value) throw new Error(`Missing pinned certificate ${name}`);
    return [name, value];
  }),
);

type TestUser = { email: string; password: string; name: string };
type ApiCall = {
  headers?: Headers;
  body?: object;
  query?: { providerId: string };
  asResponse?: boolean;
};

for (const test of pinnedTests) {
  compatScenario(`pinned ${test.name}`, async (ctx) => {
    const actor = ctx.actor("sso-provider-reader");
    function createTestAuth(includeOrgPlugin = true, enableDomainVerification = false) {
      const mode = enableDomainVerification
        ? "domain"
        : includeOrgPlugin
          ? "org-default"
          : "default";
      const users: { id: string; email: string }[] = [];
      const pendingProviders: object[] = [];
      const call = (
        action: string,
        input: { headers?: Headers; body?: object; query?: object } = {},
      ) =>
        actor.fetch(`${ctx.baseURL}/__test/server-api/sso`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            ...input,
            mode,
            action,
            headers: Object.fromEntries(input.headers ?? []),
          }),
        });
      const endpoint = async (action: string, options: ApiCall) => {
        for (const body of pendingProviders.splice(0)) {
          const seeded = await call("seed-provider", { body });
          expect(seeded.status).toBe(200);
          expect(await seeded.json()).toBe(true);
        }
        const response = await call(action, options);
        if (options.asResponse) return response;
        expect(response.status).toBe(200);
        return response.json();
      };
      return {
        auth: {
          api: {
            listSSOProviders: (options: ApiCall) => endpoint("list", options),
            getSSOProvider: (options: ApiCall) => endpoint("get", options),
            updateSSOProvider: (options: ApiCall) => endpoint("update", options),
            deleteSSOProvider: (options: ApiCall) => endpoint("delete", options),
            registerSSOProvider: (options: ApiCall) => endpoint("register", options),
          },
        },
        data: { user: users, ssoProvider: pendingProviders },
        async getAuthHeaders(user: TestUser) {
          const response = await call("signup", {
            body: { ...user, email: ctx.uniqueEmail(user.email.replace("@", "-")) },
          });
          expect(response.status).toBe(200);
          const {
            user: { id },
          } = (await response.json()) as { user: { id: string } };
          const cookie = response.headers
            .getSetCookie()
            .filter((raw) => Boolean(Cookie.parse(raw)?.value))
            .map((raw) => raw.split(";")[0])
            .join("; ");
          const headers = new Headers({ cookie });
          users.push({ id, email: user.email });
          return headers;
        },
        async createOrganization(name: string, headers: Headers) {
          const response = await call("org-create", { headers, body: { name, slug: name } });
          expect(response.status).toBe(200);
          return response.json();
        },
        async addMember(
          userId: string,
          organizationId: string,
          role: "member" | "admin" | "owner",
          headers: Headers,
        ) {
          const response = await call("org-add-member", {
            headers,
            body: { userId, organizationId, role },
          });
          expect(response.status).toBe(200);
          return response.json();
        },
        async registerSAMLProvider(headers: Headers, providerId: string, organizationId?: string) {
          const response = await call("register", {
            headers,
            body: {
              providerId,
              issuer,
              domain,
              organizationId,
              samlConfig: {
                entryPoint: `${issuer}/sso`,
                cert: certificate,
                audience: "my-audience",
                wantAssertionsSigned: true,
                idpMetadata: { entityID: issuer },
                spMetadata: {},
              },
            },
          });
          expect(response.status).toBe(200);
          return response.json();
        },
        createOIDCProviderData(userId: string, providerId: string, clientId: string) {
          pendingProviders.push({
            id: `oidc-${providerId}`,
            providerId,
            issuer,
            domain,
            userId,
            oidcConfig: JSON.stringify({
              clientId,
              clientSecret: "super-secret-value",
              discoveryEndpoint: `${issuer}/.well-known`,
              pkce: true,
            }),
          });
        },
      };
    }
    await test.run({ expect, createTestAuth, TEST_CERT: certificate, ...certificateBindings });
    return test.name;
  });
}
