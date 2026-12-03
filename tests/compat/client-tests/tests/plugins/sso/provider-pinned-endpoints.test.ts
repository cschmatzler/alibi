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
        "should return only providers owned by the user",
        "should return providers for org admin when org plugin enabled",
        "should return providers for org owner",
        "should handle comma-separated roles",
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
        "should preserve the IdP authority during a nested certificate update",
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
        "should clear a provider-level IdP-initiated callback URL",
        "should perform partial update on OIDC provider",
        "should update issuer",
        "rejects issuer updates when linked account rows exist",
        "allows same-value issuer updates when linked account rows exist",
        "rejects OIDC client id updates when linked account rows exist",
        "allows OIDC secret rotation with same identity fields when linked account rows exist",
        "allows OIDC client secret updates when linked account rows exist",
        "should return 400 when issuer is invalid URL",
        "should return 400 when SAML callbackUrl contains a fragment",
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
        "deletes linked account rows when the provider is deleted",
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
type ProviderRow = { providerId: string; userId: string; samlConfig?: string };
type MemberRow = { organizationId: string; userId: string; role: string };
type AccountRow = { providerId: string; userId: string; accountId?: string };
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
      const providers: ProviderRow[] = [];
      const members: MemberRow[] = [];
      const accounts: AccountRow[] = [];
      const knownProviderRows = new Set<ProviderRow>();
      const knownMembers = new Set<MemberRow>();
      const knownAccounts = new Set<AccountRow>();
      const inspectStoredProvider = [
        "should preserve the IdP authority during a nested certificate update",
        "should clear a provider-level IdP-initiated callback URL",
      ].some((title) => test.name.endsWith(title));
      const call = (
        action: string,
        input: {
          headers?: Headers;
          body?: object;
          query?: object;
          providerId?: string;
          userId?: string;
        } = {},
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
      const seedRows = async <Row extends object>(
        action: string,
        rows: readonly Row[],
        known: Set<Row>,
        input: (row: Row) => Row = (row) => row,
      ) => {
        for (const row of rows) {
          if (known.has(row)) continue;
          const seeded = await call(action, { body: input(row) });
          expect(seeded.status).toBe(200);
          expect(await seeded.json()).toBe(true);
          known.add(row);
        }
      };
      const endpoint = async (action: string, options: ApiCall) => {
        await seedRows("seed-provider", providers, knownProviderRows, (row) => {
          // The pinned memory fixture allows orphan rows. Give its unrelated
          // provider an actual owner so the SQL foreign key stays in force.
          if (row.userId !== "different-user-id") return row;
          const owner = users.find(({ email }) => email === "unrelated-owner@example.com");
          if (!owner) throw new Error("Missing fixture user for the unrelated provider");
          return { ...row, userId: owner.id };
        });
        await seedRows("seed-replay-member", members, knownMembers);
        for (const account of accounts) {
          if (knownAccounts.has(account)) continue;
          const { userId, providerId, accountId } = account;
          const created = await call("create-account", { body: { userId, providerId, accountId } });
          expect(created.status).toBe(200);
          expect(await created.json()).toMatchObject({ userId, providerId, accountId });
          knownAccounts.add(account);
        }
        const response = await call(action, options);
        if (action === "update" && inspectStoredProvider && response.ok) {
          const providerId = (options.body as { providerId: string }).providerId;
          const observed = await call("row", { providerId });
          expect(observed.status).toBe(200);
          const row = (await observed.json()) as ProviderRow;
          knownProviderRows.add(row);
          providers.splice(0, providers.length, row);
        }
        if (action === "delete" && accounts.length && response.ok) {
          const userId = accounts[0]!.userId;
          const observed = await call("replay-account-providers", { userId });
          expect(observed.status).toBe(200);
          const rows = (await observed.json()) as AccountRow[];
          rows.forEach((row) => knownAccounts.add(row));
          accounts.splice(0, accounts.length, ...rows);
        }
        if (options.asResponse) return response;
        expect(response.status).toBe(200);
        return response.json();
      };
      const getAuthHeaders = async (user: TestUser) => {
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
        if (
          test.name.endsWith("should return only providers owned by the user") &&
          users.length === 1
        ) {
          await getAuthHeaders({
            email: "unrelated-owner@example.com",
            password: user.password,
            name: "Unrelated Owner",
          });
        }
        return headers;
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
        data: { user: users, ssoProvider: providers, member: members, account: accounts },
        getAuthHeaders,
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
          const provider = {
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
          };
          providers.push(provider);
        },
      };
    }
    await test.run({
      expect,
      createTestAuth,
      safeJsonParse: JSON.parse,
      TEST_CERT: certificate,
      ...certificateBindings,
    });
    return test.name;
  });
}
