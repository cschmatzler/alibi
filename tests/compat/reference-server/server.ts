#!/usr/bin/env nub
import { createHash as createFixtureHash } from "node:crypto";
import { readFile as readFixtureFile } from "node:fs/promises";

import { apiKey } from "@better-auth/api-key";
import { i18n, locales } from "@better-auth/i18n";
import { mcp } from "@better-auth/mcp";
import { passkey } from "@better-auth/passkey";
import { SettingsService } from "@simplewebauthn/server";
import { type BetterAuthPlugin, betterAuth } from "better-auth";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { getMigrations } from "better-auth/db/migration";
import {
  admin,
  anonymous,
  deviceAuthorization,
  emailOTP,
  jwt,
  magicLink,
  multiSession,
  oneTimeToken,
  twoFactor,
  username,
} from "better-auth/plugins";
import { createAccessControl } from "better-auth/plugins/access";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { organization } from "better-auth/plugins/organization";
import { defaultStatements } from "better-auth/plugins/organization/access";

import { accountLinkingFixture } from "./fixtures/account-linking-fixture";
import {
  adapterBundledMemoryFixture,
  adapterCaseInsensitiveFixture,
  adapterGeneratedRowsFixture,
  adapterSuiteFixture,
  adapterTransactionsFixture,
} from "./fixtures/adapter-generated-rows";
import { additionalFieldsFixture } from "./fixtures/additional-fields-fixture";
import { createAdminBannedMessageFixture } from "./fixtures/admin-banned-message-fixture";
import { createAdminPermissionFixture } from "./fixtures/admin-permission-fixture";
import { anonymousFixture } from "./fixtures/anonymous-fixture";
import { apiErrorFixture } from "./fixtures/api-error-fixture";
import { errorPageFixture } from "./fixtures/error-page-fixture";
import { apiKeyBackgroundFixture } from "./fixtures/api-key-background-fixture";
import { createApiKeyGenerationFixture } from "./fixtures/api-key-generation-fixture";
import { createApiKeyHookFixture } from "./fixtures/api-key-hook-fixture";
import { createApiKeyOptionsFixture } from "./fixtures/api-key-options-fixture";
import { apiKeyStorageFixture } from "./fixtures/api-key-storage-fixture";
import { apiKeySchemaFixture } from "./fixtures/api-key-schema-fixture";
import { appleProviderFixture } from "./fixtures/apple-provider-fixture";
import { atlassianProviderFixture } from "./fixtures/atlassian-provider-fixture";
import { autoChangesetFixture } from "./fixtures/auto-changeset-fixture";
import { createBearerFixture } from "./fixtures/bearer-fixture";
import { createCaptchaFixture } from "./fixtures/captcha-fixture";
import { casingFixture } from "./fixtures/casing-fixture";
import { cimdDiscoveryFixture } from "./fixtures/cimd-discovery-fixture";
import { cimdValidation } from "./fixtures/cimd-validation-fixture";
import {
  cliCheckFixture,
  cliConfigCheckFixture,
  cliProjectCommandsFixture,
} from "./fixtures/cli-check-fixture";
import { cliInfoFixture } from "./fixtures/cli-info-fixture";
import { cliSecretFixture } from "./fixtures/cli-secret-fixture";
import { createClientIpFixture } from "./fixtures/client-ip-fixture";
import { cloudflareProviderFixture } from "./fixtures/cloudflare-provider-fixture";
import { cognitoProviderFixture } from "./fixtures/cognito-provider-fixture";
import { createCompromisedPasswordFixture } from "./fixtures/compromised-password-fixture";
import { createCustomSessionFixture } from "./fixtures/custom-session-fixture";
import { databaseLimitsFixture } from "./fixtures/database-limits-fixture";
import { deleteHooksFixture } from "./fixtures/delete-hooks-fixture";
import { deviceGrantFixture } from "./fixtures/device-grant-fixture";
import { createDispatchFixture } from "./fixtures/dispatch-fixture";
import { dropboxProviderFixture } from "./fixtures/dropbox-provider-fixture";
import { electronFixture } from "./fixtures/electron-fixture";
import { expoFixtures } from "./fixtures/expo-fixture";
import { facebookProviderFixture } from "./fixtures/facebook-provider-fixture";
import { figmaProviderFixture } from "./fixtures/figma-provider-fixture";
import { createFrameworkFixture } from "./fixtures/framework-fixture";
import { genericDiscoveryFixture } from "./fixtures/generic-discovery-fixture";
import { genericTokenParamsFixture } from "./fixtures/generic-token-params-fixture";
import { googleIdTokenProfiles } from "./fixtures/google-id-token-fixture";
import { huggingfaceProviderFixture } from "./fixtures/huggingface-provider-fixture";
import { idStrategyFixture } from "./fixtures/id-strategy-fixture";
import { instrumentationFixture } from "./fixtures/instrumentation-fixture.ts";
import { createJwtKeyringFixture } from "./fixtures/jwt-keyring-fixture";
import { createRemoteJwtFixture } from "./fixtures/jwt-remote-fixture";
import { kakaoProviderFixture } from "./fixtures/kakao-provider-fixture";
import { kickProviderFixture } from "./fixtures/kick-provider-fixture";
import { createLastLoginMethodFixture } from "./fixtures/last-login-method-fixture";
import { lifecycleEvents, lifecycleFixture } from "./fixtures/lifecycle-fixture";
import { lineProviderFixture } from "./fixtures/line-provider-fixture";
import { linearProviderFixture } from "./fixtures/linear-provider-fixture";
import { linkedinProviderFixture } from "./fixtures/linkedin-provider-fixture";
import { createManagedSecretsFixture } from "./fixtures/managed-secrets-fixture";
import { mcpAdmissionFixture } from "./fixtures/mcp-admission-fixture";
import { memoryAdapterFixture } from "./fixtures/memory-adapter-fixture";
import { microsoftProviderFixture } from "./fixtures/microsoft-provider-fixture";
import { createMultipleSessionFixture } from "./fixtures/multiple-session-fixture";
import { naverProviderFixture } from "./fixtures/naver-provider-fixture";
import { notionProviderFixture } from "./fixtures/notion-provider-fixture";
import { oauthClientFixture } from "./fixtures/oauth-client-fixture";
import { oauthMemoryFixture } from "./fixtures/oauth-memory-fixture";
import { baseUrlUtilities } from "./fixtures/base-url-utilities";
import { oauthAuthorizationUrls } from "./fixtures/oauth-authorization-urls";
import { oauthRequestValues } from "./fixtures/oauth-request-values";
import { secretRotation } from "./fixtures/secret-rotation";
import { oauthPopupFixture } from "./fixtures/oauth-popup-fixture";
import { oauthProviderDiscoveryControl } from "./fixtures/oauth-provider-discovery-control";
import { oauthProviderDiscovery } from "./fixtures/oauth-provider-fixture";
import { oauthResourceMetadataFixture } from "./fixtures/oauth-resource-metadata-fixture";
import { oauthProxyFixture } from "./fixtures/oauth-proxy-fixture";
import { createOneTapProfiles, googleOneTapJwks, oneTapState } from "./fixtures/one-tap-fixture";
import { openApiProfiles } from "./fixtures/open-api-fixture";
import { createOrganizationCreationFixture } from "./fixtures/organization-creation-fixture";
import { organizationCreationHooksFixture } from "./fixtures/organization-creation-hooks-fixture";
import { organizationDeletionHooksFixture } from "./fixtures/organization-deletion-hooks-fixture";
import { organizationInvitationAcceptanceFixture } from "./fixtures/organization-invitation-acceptance-fixture";
import { organizationInvitationLifecycleFixture } from "./fixtures/organization-invitation-lifecycle-fixture";
import { organizationMemberAdditionFixture } from "./fixtures/organization-member-addition-fixture";
import { organizationMemberRemovalHooksFixture } from "./fixtures/organization-member-removal-hooks-fixture";
import { organizationMemberRoleHooksFixture } from "./fixtures/organization-member-role-hooks-fixture";
import { organizationMembershipPolicyFixture } from "./fixtures/organization-membership-policy-fixture";
import { organizationTransportProbe } from "./fixtures/organization-transport-probe";
import { organizationUpdateHooksFixture } from "./fixtures/organization-update-hooks-fixture";
import { passkeyAuthenticationFixture } from "./fixtures/passkey-authentication-fixture";
import { passkeyFixture } from "./fixtures/passkey-fixture";
import { passkeyRegistrationFixture } from "./fixtures/passkey-registration-fixture";
import { callbackSnapshot, capturePasswordlessRequest } from "./fixtures/passwordless-context";
import { numericModes, numericOptions } from "./fixtures/passwordless-numeric";
import { paybinProviderFixture } from "./fixtures/paybin-provider-fixture";
import { paypalProviderFixture } from "./fixtures/paypal-provider-fixture";
import { createPhoneFixture } from "./fixtures/phone-fixture";
import { physicalCookieProfiles } from "./fixtures/physical-cookie-fixture";
import { polarProviderFixture } from "./fixtures/polar-provider-fixture";
import { postgresSchemaFixture } from "./fixtures/postgres-schema-fixture";
import { providerBatchFixture } from "./fixtures/provider-batch-fixture";
import { railwayProviderFixture } from "./fixtures/railway-provider-fixture";
import { createRateLimitFixture } from "./fixtures/rate-limit-fixture";
import { redditProviderFixture } from "./fixtures/reddit-provider-fixture";
import {
  redisScanFixture,
  redisStorageFixture,
  secondaryStorageDiagnosticsFixture,
} from "./fixtures/redis-storage-fixture.ts";
import {
  releaseClassificationFixture,
  releaseConventionalHeaderFixture,
} from "./fixtures/release-classification-fixture";
import {
  pinnedReleaseChecksFixture,
  pinnedReleaseCollectionFixture,
  releaseCollectionFixture,
} from "./fixtures/release-collection-fixture";
import {
  releaseCommentFixture,
  releaseHistoryFixture,
  releaseRenderFixture,
} from "./fixtures/release-render-fixture";
import { releaseRewriteFixture } from "./fixtures/release-rewrite-fixture";
import { schemaValidationFixture } from "./fixtures/schema-validation-fixture.ts";
import { scimFixture } from "./fixtures/scim-fixture";
import { scimMemoryFixture } from "./fixtures/scim-memory-fixture";
import { createServerEndpointFixture } from "./fixtures/server-endpoint-fixture";
import { createServerErrorFixture } from "./fixtures/server-error-fixture";
import { createSessionAdapterFailureFixture } from "./fixtures/session-adapter-failure-fixture";
import { sessionCookieCacheFixture } from "./fixtures/session-cookie-cache-fixture";
import { createSessionFieldsFixture } from "./fixtures/session-fields-fixture";
import { createSetPasswordFixture } from "./fixtures/set-password-fixture";
import { createSignupPolicyFixture } from "./fixtures/signup-policy-fixture";
import { createSiweFixture } from "./fixtures/siwe-fixture";
import { socialProviderFixture } from "./fixtures/social-provider-fixture";
import { ssoDateFixture } from "./fixtures/sso-date-fixture";
import { ssoFixture } from "./fixtures/sso-fixture";
import { ssoMemoryFixture } from "./fixtures/sso-memory-fixture";
import { requestStateFixture } from "./fixtures/request-state-fixture.ts";
import { startupDiagnosticsFixture } from "./fixtures/startup-diagnostics-fixture.ts";
import { contextDefaultsFixture } from "./fixtures/context-defaults-fixture.ts";
import { stripeFixture } from "./fixtures/stripe-fixture";
import {
  TEAM_CONFIG_PROFILES,
  teamConfigOptions,
  teamConfigEvidence,
} from "./fixtures/team-config-fixture";
import {
  telemetryAuthConfigFixture,
  telemetryContainerFixture,
  telemetryFingerprintFixture,
  telemetryFixture,
  telemetryProjectFixture,
  telemetryTransportFixture,
  telemetryVendorFixture,
  telemetryRuntimeFixture,
  telemetrySystemFixture,
} from "./fixtures/telemetry-fixture.ts";
import {
  testUtilsCleanup,
  testUtilsDefaults,
  testUtilsFixture,
} from "./fixtures/test-utils-fixture.ts";
import { createTwoFactorDeliveryFixture } from "./fixtures/two-factor-delivery-fixture";
import { createTwoFactorOtpFixture } from "./fixtures/two-factor-otp-fixture";
import { createTwoFactorPendingLookupFixture } from "./fixtures/two-factor-pending-lookup-fixture";
import { createTwoFactorPolicyFixture } from "./fixtures/two-factor-policy-fixture";
import { twoFactorTableFixture } from "./fixtures/two-factor-table-fixture";
import { createTwoFactorTotpFixture } from "./fixtures/two-factor-totp-fixture";
import { createUserLifecycleFixture } from "./fixtures/user-lifecycle-fixture";
import { createUserValidationFixture } from "./fixtures/user-validation-fixture";
import { createVerificationStorageFixture } from "./fixtures/verification-storage-fixture";
import { serveFixture } from "./http.ts";
import { createDatabase } from "./sqlite.ts";

// The installed oracle release. The harness compares it with the committed pin
// on every health check, so a dependency bump cannot run under a stale label.
const INSTALLED_BETTER_AUTH_VERSION: string = JSON.parse(
  await readFixtureFile(
    new URL("./node_modules/better-auth/package.json", import.meta.url),
    "utf8",
  ),
).version;

function getPort() {
  const idx = process.argv.indexOf("--port");
  if (idx !== -1 && process.argv[idx + 1]) {
    return Number(process.argv[idx + 1]);
  }
  return Number(process.env.PORT ?? 3100);
}

function jsonResponse(body: unknown, init?: ResponseInit) {
  return Response.json(body, init);
}

async function readJson(request: Request) {
  if (request.method === "GET" || request.method === "HEAD") {
    return null;
  }
  const text = await request.text();
  if (!text) {
    return null;
  }
  return JSON.parse(text);
}

function hasOwn(obj: unknown, key: string) {
  return !!obj && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key);
}

const PORT = getPort();
const database = createDatabase(":memory:");
const resetPasswordOutbox = new Map<string, { url: string; token: string }>();
const verificationEmailOutbox = new Map<string, { url: string; token: string }>();
const changeEmailOutbox = new Map<string, { newEmail: string; url: string; token: string }>();
const twoFactorOtpOutbox = new Map<string, { otp: string }>();
let resetPasswordMode: "capture" | "throw" = "capture";
let oauthRefreshMode: "success" | "error" = "success";
type SocialProfile = {
  sub: string;
  email: string;
  name: string;
  image: string | null;
  emailVerified: boolean;
};
const defaultSocialProfile = (): SocialProfile => ({
  sub: "google-account-id",
  email: "google@example.com",
  name: "Google Compat User",
  image: null,
  emailVerified: true,
});
let socialProfile = defaultSocialProfile();
let socialIdTokenValid = true;
type GitHubEmailRecord = {
  email: string;
  primary: boolean;
  verified: boolean;
  visibility: "public" | "private" | null;
};
type GitHubProfile = {
  id: string;
  login: string;
  name: string | null;
  email: string | null;
  avatarUrl: string | null;
  emails: GitHubEmailRecord[];
};
const defaultGitHubProfile = (): GitHubProfile => ({
  id: "github-account-id",
  login: "github-compat-user",
  name: null,
  email: null,
  avatarUrl: "https://avatars.githubusercontent.com/u/1?v=4",
  emails: [
    {
      email: "github@example.com",
      primary: true,
      verified: true,
      visibility: "private",
    },
  ],
});
let githubProfile = defaultGitHubProfile();
let githubEmailStatus = 200;
const githubRequests: string[] = [];
const oauthServer = await serveFixture({
  port: 0,
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === "/oauth/authorize" && request.method === "GET") {
      const redirectURI = url.searchParams.get("redirect_uri");
      const state = url.searchParams.get("state");
      if (!redirectURI || !state) {
        return jsonResponse({ message: "redirect_uri and state are required" }, { status: 400 });
      }
      const location = new URL(redirectURI);
      location.searchParams.set("code", "compat-code");
      location.searchParams.set("state", state);
      return Response.redirect(location.toString(), 302);
    }

    if (url.pathname === "/oauth/token" && request.method === "POST") {
      if (oauthRefreshMode === "error") {
        return jsonResponse(
          {
            error: "invalid_grant",
            error_description: "invalid refresh token",
          },
          { status: 400 },
        );
      }

      return jsonResponse({
        access_token: "new-access-token",
        refresh_token: "new-refresh-token",
        id_token: "google-id-token",
        expires_in: 3600,
        refresh_token_expires_in: 7200,
        scope: "openid,email,profile",
        token_type: "Bearer",
      });
    }

    if (url.pathname === "/oauth/userinfo") {
      return jsonResponse({
        sub: socialProfile.sub,
        email: socialProfile.email,
        name: socialProfile.name,
        picture: socialProfile.image,
        email_verified: socialProfile.emailVerified,
      });
    }

    return jsonResponse({ message: "Not found" }, { status: 404 });
  },
});
const oauthBaseURL = `http://127.0.0.1:${oauthServer.port}`;

const originalFetch = globalThis.fetch.bind(globalThis);
globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
  const request = input instanceof Request ? input : new Request(input, init);
  const url = new URL(request.url);

  if (url.href === "https://www.googleapis.com/oauth2/v3/certs") {
    return originalFetch(`${authOptions.baseURL}/__test/one-tap/jwks`);
  }
  if (url.origin === "https://oauth2.googleapis.com" && url.pathname === "/token") {
    if (oauthRefreshMode === "error") {
      return jsonResponse(
        {
          error: "invalid_grant",
          error_description: "invalid refresh token",
        },
        { status: 400 },
      );
    }

    return jsonResponse({
      access_token: "google-access-token",
      refresh_token: "google-refresh-token",
      id_token: "google-id-token",
      expires_in: 3600,
      refresh_token_expires_in: 7200,
      scope: "openid email profile",
      token_type: "Bearer",
    });
  }

  if (url.origin === "https://github.com" && url.pathname === "/login/oauth/access_token") {
    if (oauthRefreshMode === "error") {
      return jsonResponse(
        {
          error: "invalid_grant",
          error_description: "invalid refresh token",
        },
        { status: 400 },
      );
    }

    return jsonResponse({
      access_token: "github-access-token",
      refresh_token: "github-refresh-token",
      expires_in: 3600,
      refresh_token_expires_in: 7200,
      scope: "read:user user:email",
      token_type: "bearer",
    });
  }

  if (url.origin === "https://api.github.com" && url.pathname === "/user") {
    githubRequests.push("/user");
    return jsonResponse({
      id: githubProfile.id,
      login: githubProfile.login,
      name: githubProfile.name,
      email: githubProfile.email,
      avatar_url: githubProfile.avatarUrl,
    });
  }

  if (url.origin === "https://api.github.com" && url.pathname === "/user/emails") {
    githubRequests.push("/user/emails");
    return jsonResponse(
      githubEmailStatus === 200
        ? githubProfile.emails
        : { message: "Configured ancillary request failure" },
      { status: githubEmailStatus },
    );
  }

  return originalFetch(request);
};

const magicLinkOutbox = new Map<
  string,
  { url: string; token: string; metadata: unknown; context?: unknown }
>();
const magicPlugin = () =>
  magicLink({
    async sendMagicLink({ email, url, token, metadata }, ctx) {
      const identifier = ctx.context.options.basePath?.includes("magic-link-hashed")
        ? createFixtureHash("sha256").update(token).digest("base64url")
        : token;
      const context = await callbackSnapshot(ctx, `magic-link:${identifier}`);
      magicLinkOutbox.set(email, {
        url,
        token,
        metadata: metadata ?? null,
        ...(context ? { context } : {}),
      });
    },
  });
const emailOtpOutbox = new Map<string, { otp?: string; context?: unknown; generator?: unknown }>();
const captureOtpGenerator: NonNullable<Parameters<typeof emailOTP>[0]["generateOTP"]> = (
  { email, type },
  ctx,
) => {
  if (ctx?.request?.headers.get("x-callback-probe") === "issue207") {
    emailOtpOutbox.set(`${type}:${email}`, {
      generator: {
        method: ctx.request.method,
        path: new URL(ctx.request.url).pathname,
        marker: ctx.request.headers.get("x-callback-probe"),
        body: ctx.body,
        basePath: ctx.context.options.basePath,
      },
    });
  }
  return undefined;
};
const captureOtpSender: Parameters<typeof emailOTP>[0]["sendVerificationOTP"] = async (
  { email, otp, type },
  ctx,
) => {
  const identifier =
    type === "change-email"
      ? `${type}-otp-${ctx?.context.session?.user.id}:${email}`
      : `${type}-otp-${email}`;
  const context = await callbackSnapshot(ctx, identifier);
  emailOtpOutbox.set(`${type}:${email}`, {
    ...emailOtpOutbox.get(`${type}:${email}`),
    otp,
    ...(context ? { context } : {}),
  });
};

const emailOtp = () =>
  emailOTP({
    changeEmail: { enabled: true },
    generateOTP: captureOtpGenerator,
    sendVerificationOTP: captureOtpSender,
  });

const authOptions = {
  baseURL: `http://localhost:${PORT}`,
  basePath: "/api/auth",
  secret: ["compat", "test", "only", "key", "not", "real", "minimum", "32chars"].join("-"),
  database,
  emailAndPassword: {
    enabled: true,
    requireEmailVerification: false,
    minPasswordLength: 8,
    async sendResetPassword({
      user,
      url,
      token,
    }: {
      user: { email?: string } | null;
      url: string;
      token: string;
    }) {
      if (resetPasswordMode === "throw") {
        throw new Error("compat reset sender failure");
      }
      if (user?.email) {
        resetPasswordOutbox.set(user.email, { url, token });
      }
    },
  },
  emailVerification: {
    async sendVerificationEmail({
      user,
      url,
      token,
    }: {
      user: { email?: string } | null;
      url: string;
      token: string;
    }) {
      if (user?.email) {
        verificationEmailOutbox.set(user.email, { url, token });
      }
    },
  },
  user: {
    changeEmail: {
      enabled: true,
      async sendChangeEmailConfirmation({
        user,
        newEmail,
        url,
        token,
      }: {
        user: { email?: string } | null;
        newEmail: string;
        url: string;
        token: string;
      }) {
        if (user?.email) {
          changeEmailOutbox.set(user.email, { newEmail, url, token });
        }
      },
    },
    deleteUser: {
      enabled: true,
    },
  },
  rateLimit: {
    enabled: false,
  },
  socialProviders: {
    github: {
      clientId: "github-client-id",
      clientSecret: "github-client-secret",
      authorizationEndpoint: `${oauthBaseURL}/oauth/authorize`,
    },
    google: {
      clientId: "google-client-id",
      clientSecret: "google-client-secret",
      enabled: true,
      authorizationEndpoint: `${oauthBaseURL}/oauth/authorize`,
      async verifyIdToken() {
        return socialIdTokenValid;
      },
      async getUserInfo() {
        return {
          user: {
            id: socialProfile.sub,
            email: socialProfile.email,
            name: socialProfile.name,
            image: socialProfile.image ?? undefined,
            emailVerified: socialProfile.emailVerified,
          },
          data: {
            sub: socialProfile.sub,
            email: socialProfile.email,
            email_verified: socialProfile.emailVerified,
            name: socialProfile.name,
            picture: socialProfile.image,
          },
        };
      },
      async refreshAccessToken() {
        if (oauthRefreshMode === "error") {
          throw new Error("invalid refresh token");
        }

        return {
          accessToken: "google-access-token",
          refreshToken: "google-refresh-token",
          idToken: "google-id-token",
          accessTokenExpiresAt: new Date(Date.now() + 3600_000),
          refreshTokenExpiresAt: new Date(Date.now() + 7200_000),
          scopes: ["openid", "email", "profile"],
        };
      },
    },
  },
  plugins: [
    lifecycleFixture(),
    admin(),
    apiKey([
      { configId: "default", enableMetadata: true },
      { configId: "secondary", enableMetadata: true },
      {
        configId: "session",
        enableSessionForAPIKeys: true,
        apiKeyHeaders: ["x-api-key", "x-machine-key"],
      },
      { configId: "shared-first", enableSessionForAPIKeys: true, apiKeyHeaders: "x-shared-key" },
      { configId: "shared-second", enableSessionForAPIKeys: true, apiKeyHeaders: "x-shared-key" },
      { configId: "organization", references: "organization", enableMetadata: true },
    ]),
    deviceAuthorization(),
    organization(),
    passkey(),
    twoFactor({
      otpOptions: {
        async sendOTP({ user, otp }) {
          if (user.email) {
            twoFactorOtpOutbox.set(user.email, { otp });
          }
        },
      },
    }),
    emailOtp(),
    magicPlugin(),
    username(),
    genericOAuth({
      config: [
        {
          providerId: "mock",
          authorizationUrl: `${oauthBaseURL}/oauth/authorize`,
          tokenUrl: `${oauthBaseURL}/oauth/token`,
          userInfoUrl: `${oauthBaseURL}/oauth/userinfo`,
          clientId: "mock-client-id",
          clientSecret: "mock-client-secret",
          scopes: ["openid", "email", "profile"],
          pkce: true,
          async getUserInfo() {
            return {
              id: "mock-account-id",
              email: "mock@example.com",
              name: "Mock OAuth User",
              image: null,
              emailVerified: true,
            };
          },
        },
      ],
    }),
  ],
} as const;

const { runMigrations } = await getMigrations(authOptions);
await runMigrations();
const sessionFieldsFixture = await createSessionFieldsFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const idStrategies = await idStrategyFixture(authOptions);
const apiErrors = apiErrorFixture(authOptions);
const rateLimitFixture = await createRateLimitFixture(authOptions);
const clientIpFixture = await createClientIpFixture(authOptions, database);
const siweFixture = await createSiweFixture(database, authOptions, `http://localhost:${PORT}`);
const adminBannedMessageFixture = createAdminBannedMessageFixture(authOptions, database);
const adminPermissionFixture = createAdminPermissionFixture(authOptions, database);
const managedSecretsFixture = createManagedSecretsFixture(authOptions);
const customSessionFixture = createCustomSessionFixture(authOptions);
const multipleSessionFixture = createMultipleSessionFixture(authOptions);
const bearerFixture = createBearerFixture(authOptions);
const dispatchFixture = createDispatchFixture(authOptions);
const captchaFixture = createCaptchaFixture(authOptions, PORT);
const organizationCreationFixture = createOrganizationCreationFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const organizationTransport = organizationTransportProbe();
const organizationHooksFixture = organizationCreationHooksFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
  organizationTransport,
);
const organizationMembershipFixture = organizationMembershipPolicyFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const organizationInvitationLifecycle = organizationInvitationLifecycleFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const organizationInvitationFixture = organizationInvitationAcceptanceFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const organizationAdditionFixture = organizationMemberAdditionFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const organizationMemberRemovalFixture = organizationMemberRemovalHooksFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const organizationMemberRoleFixture = organizationMemberRoleHooksFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const lastLoginMethodFixture = await createLastLoginMethodFixture(authOptions, database);
const remoteJwtFixture = createRemoteJwtFixture(authOptions);
const jwtKeyringFixture = createJwtKeyringFixture(authOptions, database);
const sessionAdapterFailureFixture = await createSessionAdapterFailureFixture(
  authOptions,
  database,
);
const twoFactorPendingLookupFixture = await createTwoFactorPendingLookupFixture(
  authOptions,
  database,
);
const organizationUpdateFixture = organizationUpdateHooksFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const organizationDeletionFixture = organizationDeletionHooksFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
  organizationTransport,
);
const passkeyRegistration = passkeyRegistrationFixture(authOptions);
const passkeyAuthentication = passkeyAuthenticationFixture(
  database,
  authOptions,
  `http://localhost:${PORT}`,
);
const railwayFixture = await railwayProviderFixture(authOptions);
const redditFixture = await redditProviderFixture(authOptions);
const polarFixture = await polarProviderFixture(authOptions);
const genericDiscovery = await genericDiscoveryFixture(authOptions);
const genericTokenFixture = await genericTokenParamsFixture(authOptions);
const paypalFixture = await paypalProviderFixture(authOptions);
const notionFixture = await notionProviderFixture(authOptions);
const paybinFixture = await paybinProviderFixture(authOptions);
const cloudflareFixture = await cloudflareProviderFixture(authOptions);
const cognitoFixture = await cognitoProviderFixture(authOptions);
const dropboxFixture = await dropboxProviderFixture(authOptions);
const facebookFixture = await facebookProviderFixture(authOptions);
const microsoftFixture = await microsoftProviderFixture(authOptions);
const figmaFixture = await figmaProviderFixture(authOptions);
const huggingfaceFixture = await huggingfaceProviderFixture(authOptions);
const linkedinFixture = await linkedinProviderFixture(authOptions);
const kakaoFixture = await kakaoProviderFixture(authOptions);
const lineFixture = await lineProviderFixture(authOptions);
const linearFixture = await linearProviderFixture(authOptions);
const naverFixture = await naverProviderFixture(authOptions);
const kickFixture = await kickProviderFixture(authOptions);
const atlassianFixture = await atlassianProviderFixture(authOptions);
const appleFixture = await appleProviderFixture(authOptions);
const socialProvidersFixture = await socialProviderFixture(authOptions);
const oauthPopupProfiles = await oauthPopupFixture(authOptions);
const oauthProxyProfiles = await oauthProxyFixture(authOptions);
const cookieProxyProfiles = await oauthProxyFixture(authOptions, false, true);
const managedProxyProfiles = await oauthProxyFixture(authOptions, true);
const anonymousProfiles = await anonymousFixture(authOptions, database);
const sessionCookieCacheProfiles = await sessionCookieCacheFixture(authOptions, database);
const userLifecycleFixture = createUserLifecycleFixture(authOptions, database);
const additionalFields = await additionalFieldsFixture(authOptions);
const providerBatch = await providerBatchFixture(authOptions, database);

// Explicit configuration fixtures invoke the unchanged pinned runtime.
const verificationProfiles = new Map<string, ReturnType<typeof betterAuth>>();
const accountLinkingProfiles = accountLinkingFixture(authOptions);
for (const [path, instance] of accountLinkingProfiles.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of additionalFields.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of userLifecycleFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of polarFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of railwayFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of genericDiscovery.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of genericTokenFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of paypalFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of redditFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of providerBatch.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of notionFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of paybinFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of cloudflareFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of cognitoFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of dropboxFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of facebookFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of microsoftFixture.profiles) verificationProfiles.set(path, instance);
for (const [path, instance] of figmaFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of huggingfaceFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of linkedinFixture.profiles) verificationProfiles.set(path, instance);
for (const [path, instance] of kakaoFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of lineFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of linearFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of naverFixture.profiles) verificationProfiles.set(path, instance);
for (const [path, instance] of kickFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of atlassianFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of appleFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of socialProvidersFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of anonymousProfiles.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of sessionCookieCacheProfiles.profiles) {
  verificationProfiles.set(path, instance);
}
const apiKeyStorage = await apiKeyStorageFixture(database, authOptions);
for (const [path, instance] of apiKeyStorage.profiles) verificationProfiles.set(path, instance);

const apiKeyBackground = await apiKeyBackgroundFixture(database, authOptions);
for (const [path, instance] of apiKeyBackground.profiles) {
  verificationProfiles.set(path, instance);
}
const apiKeyGenerationFixture = createApiKeyGenerationFixture(database, authOptions);
verificationProfiles.set(apiKeyGenerationFixture.path, apiKeyGenerationFixture.auth);
const apiKeyOrgAccess = createAccessControl({
  ...defaultStatements,
  apiKey: ["create", "read", "update", "delete"],
});
verificationProfiles.set(
  "/__test/profiles/api-key-org-static/api/auth",
  betterAuth({
    ...authOptions,
    basePath: "/__test/profiles/api-key-org-static/api/auth",
    plugins: [
      username(),
      organization({
        ac: apiKeyOrgAccess,
        roles: {
          owner: apiKeyOrgAccess.newRole({
            invitation: ["create"],
            member: ["update"],
            apiKey: ["create", "read", "update", "delete"],
          }),
          admin: apiKeyOrgAccess.newRole({ apiKey: ["create"] }),
          member: apiKeyOrgAccess.newRole({ apiKey: ["read"] }),
          updater: apiKeyOrgAccess.newRole({ apiKey: ["read", "update"] }),
          deleter: apiKeyOrgAccess.newRole({ apiKey: ["read", "delete"] }),
        },
        dynamicAccessControl: { enabled: false },
      }),
      apiKey([{ configId: "default" }, { configId: "organization", references: "organization" }]),
    ],
  }),
);
const apiKeyOptionsFixture = createApiKeyOptionsFixture(database, authOptions);
verificationProfiles.set(apiKeyOptionsFixture.path, apiKeyOptionsFixture.auth);
verificationProfiles.set(
  "/__test/profiles/api-key-no-default/api/auth",
  betterAuth({
    ...authOptions,
    basePath: "/__test/profiles/api-key-no-default/api/auth",
    plugins: [username(), apiKey({ configId: "other", enableMetadata: true })],
  }),
);
const apiKeyHookFixture = createApiKeyHookFixture(database, authOptions);
verificationProfiles.set(apiKeyHookFixture.path, apiKeyHookFixture.auth);
for (const [path, instance] of managedSecretsFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of siweFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of adminBannedMessageFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of adminPermissionFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of customSessionFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of multipleSessionFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of bearerFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of dispatchFixture.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of passkeyRegistration.profiles) {
  verificationProfiles.set(path, instance);
}
for (const [path, instance] of passkeyAuthentication.profiles) {
  verificationProfiles.set(path, instance);
}
let verificationSenderCalls = 0;
for (const name of [
  "email-verification-rate-limited",
  "email-verification-required",
  "email-verification-no-signup-mail",
  "email-verification-failing-notifications",
]) {
  const path = `/__test/profiles/${name}/api/auth`;
  const instance = betterAuth({
    ...authOptions,
    basePath: path,
    emailAndPassword: { ...authOptions.emailAndPassword, requireEmailVerification: true },
    emailVerification: {
      expiresIn: 90,
      sendOnSignUp: [
        "email-verification-no-signup-mail",
        "email-verification-rate-limited",
      ].includes(name)
        ? false
        : undefined,
      sendOnSignIn: true,
      async sendVerificationEmail({ user, url, token }, request) {
        if (name === "email-verification-rate-limited") verificationSenderCalls++;
        verificationEmailOutbox.set(user.email, { url, token });
        if (
          name === "email-verification-rate-limited" &&
          request?.headers.get("x-verification-sender-mode") === "fail"
        ) {
          throw new APIError("TOO_MANY_REQUESTS", {
            code: "APPLICATION_MAIL_LIMIT",
            message: "Application mail limit reached",
          });
        }
        if (name === "email-verification-failing-notifications") {
          throw new APIError("BAD_REQUEST", { message: "fixture delivery failed" });
        }
      },
    },
    plugins: [],
  });
  verificationProfiles.set(path, instance);
}

const secondarySessionCaches = new Map<string, Map<string, { value: string; expiresAt: number }>>();
for (const name of [
  "session-secondary-only",
  "session-secondary-preserve-only",
  "session-secondary-combined",
  "session-secondary-preserved",
  "session-secondary-memory-only",
  "session-secondary-memory-combined",
  "session-secondary-memory-preserved",
  "session-secondary-memory-cookie-off",
] as const) {
  const cache = new Map<string, { value: string; expiresAt: number }>();
  secondarySessionCaches.set(name, cache);
  const path = `/__test/profiles/${name}/api/auth`;
  const memory = name.startsWith("session-secondary-memory-");
  verificationProfiles.set(
    path,
    betterAuth({
      ...authOptions,
      basePath: path,
      ...(memory && { database: undefined }),
      ...(name.endsWith("cookie-off") && { account: { storeAccountCookie: false } }),
      plugins: memory
        ? []
        : [
            ...authOptions.plugins.filter((plugin) => plugin.id !== "api-key"),
            apiKey({ enableSessionForAPIKeys: true }),
            multiSession(),
            oneTimeToken(),
          ],
      secondaryStorage: {
        async get(key) {
          const entry = cache.get(key);
          if (!entry) {
            return null;
          }
          if (entry.expiresAt <= Date.now()) {
            cache.delete(key);
            return null;
          }
          return entry.value;
        },
        async set(key, value, ttl) {
          cache.set(key, { value, expiresAt: Date.now() + ttl * 1000 });
        },
        async delete(key) {
          cache.delete(key);
        },
        async getAndDelete(key) {
          const entry = cache.get(key);
          cache.delete(key);
          return entry && entry.expiresAt > Date.now() ? entry.value : null;
        },
      },
      session: {
        ...authOptions.session,
        storeSessionInDatabase: name.endsWith("combined") || name.endsWith("preserved"),
        preserveSessionInDatabase: name.includes("preserve"),
      },
    }),
  );
}

for (const name of [
  "stateless-refresh-compact",
  "stateless-refresh-jwt",
  "stateless-refresh-deferred",
  "stateless-refresh-v2",
  "stateless-refresh-jwt-v2",
  "session-update-age",
  "session-update-age-cache",
  "session-update-age-long",
  "session-deferred-update-age",
  "session-deferred",
  "session-no-refresh",
  "session-deferred-no-refresh",
  "session-no-freshness",
  "session-cookie-cleanup",
  "i18n",
  "bounded-account-session-lists",
  "account-unlink-all",
]) {
  const path = `/__test/profiles/${name}/api/auth`;
  verificationProfiles.set(
    path,
    betterAuth({
      ...authOptions,
      basePath: path,
      ...(name.startsWith("stateless-refresh-") ? { database: undefined } : {}),
      ...(name === "bounded-account-session-lists"
        ? {
            advanced: {
              ...authOptions.advanced,
              database: { ...authOptions.advanced?.database, defaultFindManyLimit: 1 },
            },
          }
        : {}),
      ...(name === "i18n"
        ? {
            plugins: [
              ...authOptions.plugins,
              i18n({
                translations: {
                  ...locales,
                  "": { INVALID_EMAIL_OR_PASSWORD: "Empty locale dictionary" },
                  qx: {},
                  qy: { INVALID_EMAIL_OR_PASSWORD: "" },
                  de: {
                    ...locales.de,
                    INVALID_USERNAME_OR_PASSWORD: "Benutzername oder Passwort ungültig",
                  },
                },
                detection: ["header", "cookie", "session", "callback"],
                userLocaleField: "name",
                localeCookie: "auth-language",
                getLocale: async (ctx) => ctx.headers?.get("x-auth-language") ?? null,
              }),
            ],
          }
        : {}),
      session: {
        ...authOptions.session,
        ...(name.startsWith("stateless-refresh-")
          ? {
              cookieCache: {
                enabled: true,
                strategy: name.includes("jwt") ? "jwt" : "compact",
                maxAge: 8,
                refreshCache: { updateAge: 4 },
                version: name.endsWith("v2") ? "2" : "1",
              },
            }
          : {}),
        ...(name.includes("update-age")
          ? { expiresIn: 3600, updateAge: name.endsWith("-long") ? 7200 : 120 }
          : {}),
        ...(name === "session-update-age-cache"
          ? { cookieCache: { enabled: true, maxAge: 300 } }
          : {}),
        deferSessionRefresh:
          name.startsWith("session-deferred") || name.endsWith("refresh-deferred"),
        disableSessionRefresh: name.endsWith("no-refresh") || name.startsWith("stateless-refresh-"),
        ...(name === "session-no-freshness" ? { freshAge: 0 } : {}),
      },
      ...(name === "account-unlink-all"
        ? { account: { ...authOptions.account, accountLinking: { allowUnlinkingAll: true } } }
        : {}),
      ...(name === "session-cookie-cleanup"
        ? {
            account: {
              ...authOptions.account,
              storeAccountCookie: true,
              storeStateStrategy: "cookie",
            },
          }
        : {}),
    }),
  );
}

function passkeyExtensions(mode: string, registration: boolean) {
  const inputs = (marker: string, path: string) =>
    registration
      ? { credProps: false, minPinLength: marker === "registration-marker" }
      : { appid: `https://extensions.fixture.test/${marker}/${path.split("/").at(-1)}` };
  if (mode === "static") {
    return registration ? { credProps: true } : { appid: "https://extensions.fixture.test/static" };
  }
  return async ({ ctx }: any) => {
    await Promise.resolve();
    if (mode === "coded") {
      throw new APIError("FORBIDDEN", {
        code: "EXTENSIONS_DENIED",
        message: "Application extensions rejected",
      });
    }
    if (mode === "ordinary") throw new Error("Application extensions failed");
    if (registration && !ctx.context.session?.user) {
      throw new Error("actual registration session required");
    }
    return inputs(ctx.headers.get("x-extension-marker"), ctx.path);
  };
}
for (const name of [
  "passkey-fresh",
  "passkey-no-freshness",
  "passkey-acceptance",
  "passkey-extensions-static",
  "passkey-extensions-resolver",
  "passkey-extensions-coded",
  "passkey-extensions-ordinary",
  "passkey-rp-options",
  "passkey-origin-list",
  "passkey-origin-null",
]) {
  const path = `/__test/profiles/${name}/api/auth`;
  verificationProfiles.set(
    path,
    betterAuth({
      ...authOptions,
      basePath: path,
      session: { ...authOptions.session, freshAge: name === "passkey-fresh" ? 1 : 0 },
      plugins: [
        passkey(
          name.startsWith("passkey-extensions-")
            ? {
                registration: {
                  extensions: passkeyExtensions(name.slice("passkey-extensions-".length), true),
                },
                authentication: {
                  extensions: passkeyExtensions(name.slice("passkey-extensions-".length), false),
                },
              }
            : name === "passkey-rp-options"
              ? {
                  rpName: "Configured ceremony RP",
                  authenticatorSelection: {
                    residentKey: "required",
                    userVerification: "required",
                    authenticatorAttachment: "platform",
                  },
                }
              : name === "passkey-origin-list"
                ? { origin: [authOptions.baseURL as string, "http://localhost:4444"] }
                : name === "passkey-origin-null"
                  ? { origin: null }
                  : name === "passkey-acceptance"
                    ? {
                        advanced: { webAuthnChallengeCookie: "ceremony-proof" },
                      }
                    : undefined,
        ),
        username(),
      ],
    }),
  );
}

// Explicit application trust configuration, through the published verifier API.
// The synthetic CA is public test material and never a production trust anchor.
const passkeyTestCA = await readFixtureFile(
  new URL("../fixtures/passkey-attestation/ca.pem", import.meta.url),
  "utf8",
);
const passkeyTrustFormats = [
  "packed",
  "fido-u2f",
  "tpm",
  "android-key",
  "android-safetynet",
  "apple",
];

const emailChangeHookState = { stage: "none", error: "ordinary", events: [] as unknown[] };
async function emailChangeHook(
  stage: string,
  user: { id: string; email: string; emailVerified: boolean },
  request?: Request,
) {
  emailChangeHookState.events.push({
    stage,
    user: { id: user.id, email: user.email, emailVerified: user.emailVerified },
    request: request
      ? {
          path: new URL(request.url).pathname,
          method: request.method,
          marker: request.headers.get("x-email-change-marker"),
        }
      : null,
  });
  if (emailChangeHookState.stage === stage) {
    if (emailChangeHookState.error === "coded") {
      throw new APIError("FORBIDDEN", {
        code: "EMAIL_CHANGE_HOOK_VETO",
        message: "Application verification hook rejected",
      });
    }
    throw new Error("Private verification hook failure");
  }
}
function createOtpProfile(name: string) {
  const fixedCode = name.startsWith("otp-pinned");
  const proof = name.startsWith("passwordless-proof");
  return betterAuth({
    ...authOptions,
    basePath: `/__test/profiles/${name}/api/auth`,
    ...(name === "passwordless-rate-policy" || name.startsWith("passwordless-custom-")
      ? { rateLimit: { enabled: true, window: 60, max: 10000 } }
      : {}),
    verification: { disableCleanup: name === "verification-no-cleanup" },
    emailVerification:
      name === "otp-change-hooks"
        ? {
            ...authOptions.emailVerification,
            sendOnSignUp: false,
            beforeEmailVerification: (user, request) => emailChangeHook("before", user, request),
            afterEmailVerification: (user, request) => emailChangeHook("after", user, request),
          }
        : name === "passwordless-proof"
          ? { sendOnSignUp: false, autoSignInAfterVerification: true }
          : {
              ...authOptions.emailVerification,
              sendOnSignUp: false,
              autoSignInAfterVerification: proof || name === "otp-pinned",
            },
    plugins: [
      emailOTP({
        ...(name === "passwordless-rate-policy"
          ? { rateLimit: { window: 1, max: 2 } }
          : name.startsWith("passwordless-custom-")
            ? { rateLimit: { window: 1, max: 3 } }
            : {}),
        ...numericOptions(name),
        storeOTP:
          name === "passwordless-custom-hash"
            ? {
                async hash(otp: string) {
                  return `application:${createFixtureHash("sha256").update(otp).digest("hex")}`;
                },
              }
            : name.startsWith("passwordless-custom-cipher")
              ? {
                  async encrypt(otp: string) {
                    return `application:${Buffer.from([...Buffer.from(otp)].map((byte) => byte ^ 0x5a)).toString("hex")}`;
                  },
                  async decrypt(stored: string) {
                    if (name.endsWith("failure")) {
                      throw new Error("Application OTP decryption failed");
                    }
                    return Buffer.from(
                      [...Buffer.from(stored.slice("application:".length), "hex")].map(
                        (byte) => byte ^ 0x5a,
                      ),
                    ).toString();
                  },
                }
              : name === "passwordless-hashed"
                ? "hashed"
                : name === "passwordless-encrypted-reuse"
                  ? "encrypted"
                  : "plain",
        resendStrategy:
          name === "passwordless-encrypted-reuse" || name.startsWith("passwordless-custom-")
            ? "reuse"
            : "rotate",
        disableSignUp: name === "passwordless-disabled",
        overrideDefaultEmailVerification: proof,
        sendVerificationOnSignUp: name === "otp-signup-verification" || name === "otp-pinned",
        ...(name === "otp-change-disabled-omitted"
          ? {}
          : {
              changeEmail: {
                enabled: name !== "otp-change-disabled-false",
                verifyCurrentEmail: proof,
              },
            }),
        generateOTP: fixedCode ? () => "123456" : captureOtpGenerator,
        sendVerificationOTP: name === "passwordless-no-sender" ? undefined! : captureOtpSender,
      }),
    ],
  });
}
const otpProfiles = new Map<string, ReturnType<typeof createOtpProfile>>();
for (const name of [
  "passwordless-no-sender",
  "otp-change-hooks",
  "otp-change-disabled-omitted",
  "otp-change-disabled-false",
  "passwordless-rate-policy",
  "otp-signup-verification",
  "otp-pinned",
  "otp-pinned-consumption",
  "passwordless-hashed",
  "passwordless-custom-hash",
  "passwordless-custom-cipher",
  "passwordless-custom-cipher-failure",
  "passwordless-encrypted-reuse",
  "passwordless-proof",
  "passwordless-proof-explicit",
  "passwordless-disabled",
  "verification-cleanup",
  "verification-no-cleanup",
  ...numericModes.map((mode) => `passwordless-numeric-${mode}`),
]) {
  otpProfiles.set(name, createOtpProfile(name));
}

let magicHasherMode = "success";
const magicGeneratorState = { mode: "success", receipts: [] as string[] };
const magicProfiles = new Map<string, ReturnType<typeof betterAuth>>();
for (const name of [
  "magic-link-rate-policy",
  "magic-link-hashed",
  "magic-link-hashed-custom-token",
  "magic-link-custom-hasher",
  "magic-link-custom-hasher-errors",
  "magic-link-generator-reject",
  "magic-link-sender-coded",
  "magic-link-sender-ordinary",
  "magic-link-disabled",
  ...numericModes
    .filter((mode) => mode.startsWith("lifetime-"))
    .map((mode) => `magic-link-numeric-${mode}`),
]) {
  magicProfiles.set(
    name,
    betterAuth({
      ...authOptions,
      basePath: `/__test/profiles/${name}/api/auth`,
      ...(name === "magic-link-rate-policy"
        ? { rateLimit: { enabled: true, window: 60, max: 10000 } }
        : {}),
      emailVerification: { ...authOptions.emailVerification, sendOnSignUp: false },
      plugins: [
        magicLink({
          ...(name === "magic-link-rate-policy" ? { rateLimit: { window: 1, max: 2 } } : {}),
          ...numericOptions(name),
          storeToken: name.startsWith("magic-link-custom-hasher")
            ? {
                type: "custom-hasher",
                hash: async (token: string) => {
                  await Promise.resolve();
                  if (name.endsWith("-errors") && magicHasherMode === "coded") {
                    throw new APIError("FORBIDDEN", {
                      code: "MAGIC_HASH_REJECTED",
                      message: "Application hasher rejected",
                    });
                  }
                  if (name.endsWith("-errors") && magicHasherMode === "ordinary") {
                    throw new Error("Application hasher failed");
                  }
                  return `application:${token}`;
                },
              }
            : name.startsWith("magic-link-hashed")
              ? "hashed"
              : "plain",
          ...(name === "magic-link-hashed-custom-token"
            ? { generateToken: async (email: string) => `custom-link-${email}` }
            : {}),
          ...(name === "magic-link-generator-reject"
            ? {
                generateToken: async (email: string) => {
                  await Promise.resolve();
                  magicGeneratorState.receipts.push(email);
                  if (magicGeneratorState.mode === "coded") {
                    throw new APIError("FORBIDDEN", {
                      code: "MAGIC_GENERATOR_REJECTED",
                      message: "Application generator rejected",
                    });
                  }
                  return `controlled-link-${email}`;
                },
              }
            : {}),
          disableSignUp: name === "magic-link-disabled",
          async sendMagicLink({ email, url, token, metadata }, ctx) {
            const identifier = name.startsWith("magic-link-custom-hasher")
              ? `application:${token}`
              : ctx.context.options.basePath?.includes("magic-link-hashed")
                ? createFixtureHash("sha256").update(token).digest("base64url")
                : token;
            const context = await callbackSnapshot(ctx, `magic-link:${identifier}`);
            magicLinkOutbox.set(email, {
              url,
              token,
              metadata: metadata ?? null,
              ...(context ? { context } : {}),
            });
            if (name === "magic-link-sender-coded") {
              throw new APIError("FORBIDDEN", {
                code: "MAGIC_DELIVERY_REJECTED",
                message: "Application delivery rejected",
              });
            }
            if (name === "magic-link-sender-ordinary") {
              throw new Error("Application delivery failed");
            }
          },
        }),
      ],
    }),
  );
}

const phoneFixture = await createPhoneFixture(authOptions, twoFactorOtpOutbox);
const twoFactorTotpFixture = createTwoFactorTotpFixture(authOptions);
const twoFactorPolicyFixture = createTwoFactorPolicyFixture(authOptions, database);
const twoFactorOtpFixture = createTwoFactorOtpFixture(authOptions, database);
const twoFactorDeliveryFixture = createTwoFactorDeliveryFixture(authOptions, database);
const physicalCookies = physicalCookieProfiles(authOptions, database);
for (const [path, auth] of physicalCookies.profiles) {
  verificationProfiles.set(path, auth);
}
const deviceGrant = await deviceGrantFixture(authOptions);
const deletionHooks = deleteHooksFixture(authOptions);
const customFactorTable = await twoFactorTableFixture(authOptions);
let customApiKeySchema: ReturnType<typeof apiKeySchemaFixture> | undefined;
const postgresSchema = await postgresSchemaFixture(authOptions);
const casing = await casingFixture(authOptions);
const auth = betterAuth(authOptions);
const errorPageAuth = betterAuth({
  ...authOptions,
  basePath: "/__test/profiles/error-page/api/auth",
  onAPIError: { customizeDefaultErrorPage: {} },
});
for (const mode of ["redirect", "html"]) {
  const path = `/__test/profiles/error-url-${mode}/api/auth`;
  verificationProfiles.set(
    path,
    betterAuth({
      ...authOptions,
      basePath: path,
      onAPIError: {
        errorURL: "/problem?keep=a%2Bb#error-panel",
        ...(mode === "html" ? { customizeDefaultErrorPage: {} } : {}),
      },
    }),
  );
}
const authContext = await auth.$context;
const oneTapProfiles = createOneTapProfiles(authOptions);
const googleIdProfiles = googleIdTokenProfiles(authOptions);
const setPasswordFixture = createSetPasswordFixture(database, authOptions);
const verificationStorageFixture = await createVerificationStorageFixture(database, authOptions);
const signupPolicyFixture = createSignupPolicyFixture(database, authOptions);
const compromisedPasswordFixture = await createCompromisedPasswordFixture(database, authOptions);
const serverErrorFixture = createServerErrorFixture(authOptions);
const frameworkFixture = createFrameworkFixture(authOptions);
const serverEndpointFixture = await createServerEndpointFixture(database, authOptions);
verificationProfiles.set(serverEndpointFixture.path, serverEndpointFixture.auth);
const serverEndpointCacheFixture = await createServerEndpointFixture(
  database,
  {
    ...authOptions,
    session: {
      ...authOptions.session,
      cookieCache: { enabled: true, strategy: "compact", maxAge: 300 },
    },
  },
  "server-dispatch-cache",
);
verificationProfiles.set(serverEndpointCacheFixture.path, serverEndpointCacheFixture.auth);
const serverEndpointVersionFixture = await createServerEndpointFixture(
  database,
  authOptions,
  "server-dispatch-cache-version",
);
verificationProfiles.set(serverEndpointVersionFixture.path, serverEndpointVersionFixture.auth);
const serverEndpointDynamicFixtures = await Promise.all(
  [
    "server-dispatch-dynamic",
    "server-dispatch-dynamic-fallback",
    "server-dispatch-dynamic-path",
    "server-dispatch-api-key",
    "server-dispatch-api-key-multi",
  ].map((profile) =>
    createServerEndpointFixture(database, authOptions, profile),
  ),
);
for (const fixture of serverEndpointDynamicFixtures) {
  verificationProfiles.set(fixture.path, fixture.auth);
}
const userValidationFixture = await createUserValidationFixture(database, authOptions);

const ottCallbackState = { mode: "success", events: [] as unknown[], serial: 0 };
function ottCallbackResult(stage: string) {
  if (ottCallbackState.mode === `${stage}-ordinary`) throw new Error("private OTT callback cause");
  if (ottCallbackState.mode === `${stage}-veto`) {
    throw new APIError("FORBIDDEN", { code: "OTT_VETO", message: "OTT callback veto" });
  }
}
const OTT_PROFILE_NAMES = [
  "ott-composed",
  "ott-custom-callback",
  "ott-custom-header",
  "ott-default",
  "ott-short-lived",
  "ott-hashed",
  "ott-no-cookie",
  "ott-server-header",
  "ott-refresh-disabled",
  "ott-refresh-deferred",
] as const;
const ottExposedHeaderFixture: BetterAuthPlugin = {
  id: "ott-exposed-header-fixture",
  hooks: {
    after: [
      {
        matcher: () => true,
        handler: createAuthMiddleware(async (ctx) => {
          ctx.setHeader(
            "access-control-expose-headers",
            " existing, ,existing, set-ott, set-ott, Existing ",
          );
        }),
      },
    ],
  },
};
const ottProfiles = new Map(
  OTT_PROFILE_NAMES.map((name) => {
    const options = {
      ...authOptions,
      basePath: `/__test/profiles/${name}/api/auth`,
      session: {
        disableSessionRefresh: name === "ott-refresh-disabled",
        deferSessionRefresh: name === "ott-refresh-deferred",
        ...(name === "ott-composed"
          ? { cookieCache: { enabled: true, strategy: "compact" as const } }
          : {}),
      },
      ...(name === "ott-composed"
        ? {
            databaseHooks: {
              ...authOptions.databaseHooks,
              session: {
                create: {
                  before: async (session) => ({
                    data: {
                      ...session,
                      token: String(++ottCallbackState.serial).padStart(32, "0"),
                    },
                  }),
                },
              },
              verification: {
                create: {
                  before: async (verification) => {
                    if (
                      verification.identifier.startsWith("one-time-token:") &&
                      ottCallbackState.mode === "verification-cancel"
                    ) {
                      ottCallbackState.events.push({
                        stage: "verification-cancel",
                        identifier: verification.identifier,
                        value: verification.value,
                      });
                      return false;
                    }
                    return { data: verification };
                  },
                },
              },
            },
          }
        : {}),
      plugins: [
        ...authOptions.plugins.filter(
          (plugin) => name !== "ott-composed" || plugin.id !== "two-factor",
        ),
        ...(name === "ott-composed" ? [twoFactor()] : []),
        ...(name === "ott-server-header" ? [ottExposedHeaderFixture] : []),
        oneTimeToken({
          ...(name === "ott-short-lived" ? { expiresIn: 0.05 } : {}),
          ...(["ott-custom-callback", "ott-custom-header"].includes(name)
            ? {
                generateToken: async (session, ctx) => {
                  ottCallbackState.events.push({
                    stage: "generate",
                    userId: session.user.id,
                    session: {
                      id: session.session.id,
                      userId: session.session.userId,
                      token: session.session.token,
                      expiresAt: session.session.expiresAt,
                    },
                    request: ctx.request
                      ? {
                          path: ctx.path,
                          method: ctx.request.method,
                          marker: ctx.headers?.get("x-ott-marker") ?? null,
                        }
                      : null,
                  });
                  ottCallbackResult("generate");
                  return name === "ott-custom-header"
                    ? `ott-header-token-${++ottCallbackState.serial}`
                    : ctx.request
                      ? "ott-custom-token"
                      : "ott-custom-server-token";
                },
              }
            : {}),
          storeToken: ["ott-custom-callback", "ott-custom-header"].includes(name)
            ? {
                type: "custom-hasher",
                hash: async (token: string) => {
                  ottCallbackState.events.push({ stage: "hash", token });
                  ottCallbackResult("hash");
                  return `digest-${token}`;
                },
              }
            : name === "ott-hashed"
              ? "hashed"
              : "plain",
          disableSetSessionCookie: name === "ott-no-cookie",
          disableClientRequest: name === "ott-server-header",
          setOttHeaderOnNewSession: [
            "ott-server-header",
            "ott-composed",
            "ott-custom-header",
          ].includes(name),
        }),
        ...(name === "ott-composed"
          ? [
              anonymous({ generateRandomEmail: () => "ott-composed-anonymous@fixture.test" }),
              multiSession(),
              // Keep the real owner payload and signer while making repeated
              // publication independent of a whole-second wall-clock boundary.
              jwt({
                jwt: {
                  definePayload: ({ user }) => ({
                    ...user,
                    iat: Math.floor(user.createdAt.getTime() / 1000),
                  }),
                },
              }),
            ]
          : []),
      ],
    };
    return [name, { auth: betterAuth(options), options }] as const;
  }),
);
const deviceCallbackEvents: Record<string, unknown>[] = [];
const deviceGeneratorEvents: { kind: string; value: string }[] = [];
const deviceProfiles = new Map(
  [
    "device-collision-retry",
    "device-collision-exhaustion",
    "device-callback-success",
    "device-length-507",
    "device-length-506",
    "device-custom",
    "device-configured",
    "device-unicode",
    "device-too-long",
    "device-empty",
    "device-fractional",
    "device-negative",
    "device-negative-interval",
    "device-generator-error",
    "device-user-generator-error",
    "device-validation-error",
    "device-request-error",
    "device-generator-throw",
    "device-user-generator-throw",
    "device-validation-throw",
    "device-request-throw",
  ].map((name) => {
    let deviceIndex = 0;
    let userIndex = 0;
    const generateCollisionCode = (kind: "device" | "user") => {
      const index = kind === "device" ? deviceIndex++ : userIndex++;
      const values =
        kind === "device"
          ? [
              "retry-device-original",
              "retry-device-original",
              "retry-device-user-collision",
              "retry-device-later",
              "retry-device-third",
            ]
          : [
              "retry-user-original",
              "retry-user-device-collision",
              "retry-user-original",
              "retry-user-later",
              "retry-user-third",
            ];
      const value = name === "device-collision-exhaustion" ? `constant-${kind}` : values[index]!;
      deviceGeneratorEvents.push({ kind, value });
      return value;
    };
    const failCallback = () => {
      if (name.endsWith("-throw")) throw new Error("Private device callback failure");
      throw new APIError("BAD_REQUEST", {
        code: "DEVICE_CALLBACK_FAILED",
        message: "Configured device callback failed",
      });
    };
    const options = {
      ...authOptions,
      basePath: `/__test/profiles/${name}/api/auth`,
      plugins: [
        deviceAuthorization({
          ...(name.startsWith("device-collision-")
            ? {
                generateDeviceCode: async () => generateCollisionCode("device"),
                generateUserCode: async () => generateCollisionCode("user"),
              }
            : {}),
          ...(name === "device-callback-success"
            ? {
                onDeviceAuthRequest: async (clientId: string, scope: string | undefined) => {
                  const rows = await authContext.adapter.findMany({
                    model: "deviceCode",
                    where: [{ field: "clientId", value: clientId }],
                  });
                  deviceCallbackEvents.push({
                    clientId,
                    scope: scope ?? null,
                    persistedBeforeCallback: rows.length,
                  });
                },
              }
            : {}),
          ...(name === "device-length-507" ? { userCodeLength: 4 } : {}),
          ...(name === "device-length-506" ? { deviceCodeLength: 16 } : {}),
          ...(name === "device-custom"
            ? {
                generateDeviceCode: async () => "custom-device-🔐",
                generateUserCode: async () => " café-Code! ",
              }
            : {}),
          ...(name === "device-configured"
            ? {
                expiresIn: "120s",
                interval: "2s",
                verificationUri:
                  "https://verification.fixture/device?keep=a&user_code=old&keep=b&user_code=other#fragment",
                validateClient: async (clientId: string) => clientId === "allowed-client",
              }
            : {}),
          ...(name === "device-unicode"
            ? {
                generateDeviceCode: async () => "😀".repeat(191),
                generateUserCode: () => "boundary-user",
              }
            : {}),
          ...(name.endsWith("-error") || name.endsWith("-throw")
            ? {
                generateDeviceCode: () => `${name}-code`,
                generateUserCode: () => `${name}-user`,
                ...(name.startsWith("device-generator-")
                  ? { generateDeviceCode: async () => failCallback() }
                  : {}),
                ...(name.startsWith("device-user-generator-")
                  ? { generateUserCode: async () => failCallback() }
                  : {}),
                ...(name.startsWith("device-validation-")
                  ? { validateClient: async () => failCallback() }
                  : {}),
                ...(name.startsWith("device-request-")
                  ? { onDeviceAuthRequest: async () => failCallback() }
                  : {}),
              }
            : {}),
          ...(name === "device-empty"
            ? { generateDeviceCode: () => "", generateUserCode: async () => "" }
            : {}),
          ...(name === "device-fractional"
            ? { expiresIn: "1.75s", interval: "0.25s", verificationUri: "/verify-relative" }
            : {}),
          ...(name === "device-negative-interval" ? { expiresIn: "120s", interval: "-0.25s" } : {}),
          ...(name === "device-negative"
            ? { expiresIn: "-1.25s", interval: "-0.25s", verificationUri: "" }
            : {}),
          ...(name === "device-too-long"
            ? { generateDeviceCode: async () => "😀".repeat(192) }
            : {}),
        }),
      ],
    };
    return [name, betterAuth(options)] as const;
  }),
);
const JWT_PROFILE_NAMES = [
  "jwt-default",
  "jwt-es256",
  "jwt-es512",
  "jwt-rs256",
  "jwt-ps256",
  "jwt-claims",
  "jwt-path-header",
  "jwt-plain-rotation",
  "jwt-session-normal",
  "jwt-session-disabled",
  "jwt-session-deferred",
] as const;
const jwtProfiles = new Map(
  JWT_PROFILE_NAMES.map((name) => {
    const sessionProfile = name.startsWith("jwt-session-");
    const options = {
      ...authOptions,
      basePath: `/__test/profiles/${name}/api/auth`,
      session: {
        ...authOptions.session,
        disableSessionRefresh: name === "jwt-session-disabled",
        deferSessionRefresh: name === "jwt-session-deferred",
      },
      plugins: [
        ...authOptions.plugins.filter((plugin) => !sessionProfile || plugin.id !== "api-key"),
        ...(sessionProfile
          ? [apiKey({ enableSessionForAPIKeys: true, enableMetadata: true })]
          : []),
        ...(sessionProfile
          ? [
              {
                id: "jwt-earlier-exposed-headers",
                hooks: {
                  after: [
                    {
                      matcher: (ctx) => ctx.path === "/get-session",
                      handler: createAuthMiddleware(async (ctx) => {
                        ctx.setHeader(
                          "access-control-expose-headers",
                          " existing, ,existing, set-auth-jwt, set-auth-jwt, Existing ",
                        );
                      }),
                    },
                  ],
                },
              } satisfies BetterAuthPlugin,
            ]
          : []),
        jwt({
          jwks: {
            keyPairConfig:
              name === "jwt-es256"
                ? { alg: "ES256", crv: "P-256" }
                : name === "jwt-es512"
                  ? { alg: "ES512", crv: "P-521" }
                  : name === "jwt-rs256"
                    ? { alg: "RS256" }
                    : name === "jwt-ps256"
                      ? { alg: "PS256" }
                      : { alg: "EdDSA", crv: "Ed25519" },
            ...(name === "jwt-path-header" ? { jwksPath: "/.well-known/jwks.json" } : {}),
            ...(name === "jwt-plain-rotation"
              ? { disablePrivateKeyEncryption: true, rotationInterval: 3600, gracePeriod: 3600 }
              : {}),
          },
          ...(name === "jwt-claims"
            ? {
                jwt: {
                  issuer: "fixture-issuer",
                  audience: "fixture-audience",
                  expirationTime: "60s",
                },
              }
            : {}),
          ...(sessionProfile
            ? { jwt: { definePayload: (session) => ({ snapshot: session }) } }
            : {}),
          disableSettingJwtHeader: name === "jwt-path-header",
        }),
      ],
    };
    return [name, { auth: betterAuth(options), options }] as const;
  }),
);
await (await getMigrations(jwtProfiles.get("jwt-default")!.options)).runMigrations();

function jwtRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

type RolePolicyBarrier = {
  entered: Promise<void>;
  enter: () => void;
  released: Promise<void>;
  release: () => void;
};
const rolePolicyBarriers = new Map<string, RolePolicyBarrier>();
async function waitForRolePolicy(promise: Promise<void>, message: string) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      promise,
      new Promise<void>((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), 10000);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

const numericPolicyEvents = new Map<string, unknown[]>();
function numericEvent(organizationId: string, event: Record<string, unknown>) {
  const events = numericPolicyEvents.get(organizationId) ?? [];
  events.push({ organizationId, ...event });
  numericPolicyEvents.set(organizationId, events);
}
function numericCallbacks(name: string) {
  const raw = teamNumericValue(name);
  return {
    maximumTeams: async ({ organizationId, session }: any, ctx: any) => {
      const row = database
        .prepare("SELECT name FROM organization WHERE id=?")
        .get(organizationId) as { name: string };
      numericEvent(organizationId, {
        event: "maximumTeams",
        userId: session?.user.id ?? null,
        session: { userId: session?.session.userId ?? null },
        activeOrganizationId: session?.session.activeOrganizationId ?? null,
        organizationName: row.name,
        header: ctx?.headers?.get("x-numeric-policy") ?? null,
        requestMethod: ctx?.request?.method ?? null,
      });
      if (ctx?.headers?.get("x-numeric-policy") === "insert") {
        for (let i = 0; i < 2; i++) {
          await ctx.context.adapter.create({
            model: "team",
            data: {
              organizationId,
              name: `Callback team ${i}`,
              memberCount: 0,
              createdAt: new Date(),
              updatedAt: new Date(),
            },
          });
        }
      }
      return raw;
    },
    maximumMembersPerTeam: async ({ organizationId, teamId, session }: any) => {
      numericEvent(organizationId, {
        event: "maximumMembersPerTeam",
        teamId,
        userId: session.user.id,
        session: { userId: session.session.userId },
        activeOrganizationId: session.session.activeOrganizationId ?? null,
      });
      return raw;
    },
    maximumRolesPerOrganization: async (organizationId: string) => {
      const row = database
        .prepare("SELECT name FROM organization WHERE id=?")
        .get(organizationId) as { name: string };
      numericEvent(organizationId, {
        event: "maximumRolesPerOrganization",
        organizationName: row.name,
      });
      if (row.name === "Callback writes roles") {
        const { adapter } = await teamProfiles.get(name)!.auth.$context;
        for (let i = 0; i < 2; i++) {
          await adapter.create({
            model: "organizationRole",
            data: {
              organizationId,
              role: `callback${i}`,
              permission: "{}",
              createdAt: new Date(),
              updatedAt: null,
            },
          });
        }
      }
      return raw!;
    },
  };
}
const NUMERIC_TEAM_PROFILES = [
  "zero",
  "fraction",
  "negative",
  "nan",
  "infinity",
  "negative-infinity",
]
  .flatMap((mode) => [`org-numeric-fixed-${mode}`, `org-numeric-async-${mode}`])
  .concat("org-numeric-fixed-unset");
function teamNumericValue(name: string): number | undefined {
  const mode = name.replace(/^org-numeric-(fixed|async)-/, "");
  return (
    {
      zero: 0,
      fraction: 1.5,
      negative: -1.5,
      nan: NaN,
      infinity: Infinity,
      "negative-infinity": -Infinity,
    } as Record<string, number>
  )[mode];
}
const TEAM_PROFILES = [
  ...TEAM_CONFIG_PROFILES,
  ...NUMERIC_TEAM_PROFILES,
  "org-deletion-disabled",
  "org-teams",
  "org-teams-no-default",
  "org-teams-disabled",
  "org-roles-without-teams",
  "org-teams-limited",
  "org-teams-removable",
  "org-teams-dynamic",
  "org-roles-limited",
  "org-roles-no-ac",
  "org-roles-delegated",
  "org-roles-callback",
] as const;
const teamProfiles = new Map(
  TEAM_PROFILES.map((name) => {
    const numeric = name.startsWith("org-numeric-");
    const raw = teamNumericValue(name);

    const dynamic = numeric || name === "org-teams-dynamic" || name.startsWith("org-roles-");
    const statements =
      name === "org-roles-delegated"
        ? ({ ...defaultStatements, apiKey: ["create", "read", "update", "delete"] } as const)
        : defaultStatements;
    const ac = createAccessControl(statements);
    const options = {
      ...authOptions,
      basePath: `/__test/profiles/${name}/api/auth`,
      ...(name === "org-roles-callback"
        ? { advanced: { ...authOptions.advanced, database: { defaultFindManyLimit: 1 } } }
        : {}),
      plugins: [
        ...authOptions.plugins.filter((plugin) => plugin.id !== "organization"),
        organization({
          disableOrganizationDeletion: name === "org-deletion-disabled",
          ...(numeric
            ? {
                organizationHooks: {
                  beforeCreateTeam: async ({ organization }) => {
                    numericEvent(organization.id, { event: "beforeCreateTeam" });
                  },
                  beforeAddTeamMember: async ({ team, user, organization }) => {
                    if (organization.name === "Legacy seats") {
                      database.prepare("UPDATE team SET memberCount=5 WHERE id=?").run(team.id);
                    }
                    numericEvent(organization.id, {
                      event: "beforeAddTeamMember",
                      teamId: team.id,
                      target: { userId: user.id },
                    });
                  },
                  afterAddTeamMember: async ({ team, user, organization }) => {
                    numericEvent(organization.id, {
                      event: "afterAddTeamMember",
                      teamId: team.id,
                      target: { userId: user.id },
                    });
                  },
                },
              }
            : {}),
          ...(dynamic
            ? {
                dynamicAccessControl: {
                  enabled: true,
                  ...(numeric
                    ? {
                        maximumRolesPerOrganization: name.includes("-async-")
                          ? numericCallbacks(name).maximumRolesPerOrganization
                          : raw,
                      }
                    : {}),
                  ...(name === "org-roles-limited" ? { maximumRolesPerOrganization: 1 } : {}),
                  ...(name === "org-roles-callback"
                    ? {
                        maximumRolesPerOrganization: async (organizationId: string) => {
                          const barrier = rolePolicyBarriers.get(organizationId);
                          if (barrier) {
                            barrier.enter();
                            await waitForRolePolicy(
                              barrier.released,
                              "Role policy release timed out",
                            );
                          }
                          const row = database
                            .prepare("SELECT name FROM organization WHERE id=?")
                            .get(organizationId) as { name: string } | null;
                          if (!row) {
                            throw new Error("Organization not found");
                          }
                          return row.name === "Two role budget" ? 2 : 1;
                        },
                      }
                    : {}),
                },
              }
            : {}),
          ...(dynamic && name !== "org-roles-no-ac" ? { ac } : {}),
          ...(name === "org-roles-delegated"
            ? {
                roles: {
                  owner: ac.newRole(statements),
                  delegator: ac.newRole({ team: ["create"], ac: ["create", "read", "update"] }),
                  auditor: ac.newRole({ member: ["update"] }),
                  member: ac.newRole({}),
                },
              }
            : {}),
          teams: {
            enabled: name !== "org-teams-disabled" && name !== "org-roles-without-teams",
            defaultTeam: { enabled: !numeric && name !== "org-teams-no-default" },
            ...(numeric
              ? name.includes("-async-")
                ? {
                    maximumTeams: numericCallbacks(name).maximumTeams,
                    maximumMembersPerTeam: numericCallbacks(name).maximumMembersPerTeam,
                  }
                : { maximumTeams: raw, maximumMembersPerTeam: raw }
              : {}),
            allowRemovingAllTeams: name === "org-teams-removable",
            ...(name === "org-teams-limited"
              ? {
                  maximumTeams: async ({ session }, ctx) =>
                    session?.user.name === "limit-owner" &&
                    ctx?.headers?.get("x-team-policy") === "expanded"
                      ? 3
                      : 1,
                  maximumMembersPerTeam: async ({ session }) =>
                    session.user.name === "limit-owner" ? 1 : 0,
                }
              : {}),
          },
          ...(TEAM_CONFIG_PROFILES.includes(name as any) ? teamConfigOptions(name, database) : {}),
        }),
      ],
    };
    return [name, { auth: betterAuth(options), options }] as const;
  }),
);
for (const { options } of teamProfiles.values()) {
  await (await getMigrations(options)).runMigrations();
}

const teamStorageBackups = new Map<string, Record<string, unknown>>();
async function teamFixture(request: Request, url: URL): Promise<Response | undefined> {
  const profileName = url.pathname.match(/^\/__test\/profiles\/([^/]+)\/api\/auth(?:\/|$)/)?.[1];
  if (profileName) {
    const profile = [...teamProfiles.entries()].find(([name]) => name === profileName)?.[1];
    return profile?.auth.handler(request);
  }
  if (url.pathname === "/__test/organization-state" && request.method === "GET") {
    const organizationId = url.searchParams.get("organizationId");
    if (!organizationId) {
      return jsonResponse({ message: "organizationId is required" }, { status: 400 });
    }
    const profileName = url.searchParams.get("profile") ?? "org-teams";
    const selected = [...teamProfiles.entries()].find(([name]) => name === profileName)?.[1].auth;
    if (!selected) {
      return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    }
    const { adapter } = await selected.$context;
    const where = [{ field: "organizationId", value: organizationId }];
    const sortBy = { field: "createdAt", direction: "asc" } as const;
    const [teams, members, invitations] = await Promise.all(
      ["team", "member", "invitation"].map((model) =>
        adapter.findMany<Record<string, unknown>>({ model, where, sortBy, limit: 10000 }),
      ),
    );
    if (!teams || !members || !invitations) {
      throw new Error("Organization state query failed");
    }
    const roles =
      profileName === "org-teams-dynamic" ||
      profileName.startsWith("org-roles-") ||
      profileName.startsWith("org-numeric-")
        ? await adapter.findMany<Record<string, unknown>>({
            model: "organizationRole",
            where,
            sortBy,
            limit: 10000,
          })
        : [];
    const teamMembers = (
      await Promise.all(
        teams.map((team) =>
          adapter.findMany<Record<string, unknown>>({
            model: "teamMember",
            where: [{ field: "teamId", value: String(team.id) }],
            sortBy,
            limit: 10000,
          }),
        ),
      )
    ).flat();
    return jsonResponse({
      teams: teams.map((team) => ({
        id: team.id,
        name: team.name,
        organizationId: team.organizationId,
        createdAt: team.createdAt,
        updatedAt: team.updatedAt,
        memberCount: team.memberCount,
      })),
      teamMembers: teamMembers.map((member) => ({
        id: member.id,
        teamId: member.teamId,
        userId: member.userId,
        createdAt: member.createdAt,
      })),
      roles,
      members,
      invitations,
    });
  }
  if (url.pathname === "/__test/server-api/bearer" && request.method === "POST") {
    return bearerFixture.control(request);
  }
  if (url.pathname === "/__test/server-api/custom-session" && request.method === "POST") {
    return customSessionFixture.server(request);
  }
  if (url.pathname === "/__test/server-api/api-key-list" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.listApiKeys({
      ...(Object.hasOwn(input ?? {}, "query")
        ? { query: input.query as Parameters<typeof auth.api.listApiKeys>[0]["query"] }
        : {}),
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/api-key-delete" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.deleteApiKey({
      body: input?.body as Parameters<typeof auth.api.deleteApiKey>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/phone-update-user" && request.method === "POST") {
    const input = await readJson(request);
    const selected = phoneFixture.profiles.get(input?.profile ?? "phone-default");
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    try {
      return await selected.api.updateUser({
        body: input?.body as Parameters<typeof selected.api.updateUser>[0]["body"],
        headers: new Headers(input?.headers as Record<string, string>),
        asResponse: true,
      });
    } catch (error) {
      if (error instanceof APIError) {
        return Response.json(error.body, {
          status: error.statusCode,
          headers: { "content-type": "application/json" },
        });
      }
      throw error;
    }
  }
  if (url.pathname === "/__test/server-api/phone-verification" && request.method === "POST") {
    const input = await readJson(request);
    const selected = phoneFixture.profiles.get(input?.profile ?? "phone-default");
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.verifyPhoneNumber({
      body: input?.body as Parameters<typeof selected.api.verifyPhoneNumber>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/phone-sign-in" && request.method === "POST") {
    const input = await readJson(request);
    const selected = phoneFixture.profiles.get(input?.profile ?? "phone-default");
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.signInPhoneNumber({
      body: input?.body as Parameters<typeof selected.api.signInPhoneNumber>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/phone-reset-password" && request.method === "POST") {
    const input = await readJson(request);
    const selected = phoneFixture.profiles.get(input?.profile ?? "phone-default");
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.resetPasswordPhoneNumber({
      body: input?.body as Parameters<typeof selected.api.resetPasswordPhoneNumber>[0]["body"],
      asResponse: true,
    });
  }
  if (
    url.pathname === "/__test/server-api/phone-request-password-reset" &&
    request.method === "POST"
  ) {
    const input = await readJson(request);
    const selected = phoneFixture.profiles.get(input?.profile ?? "phone-default");
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.requestPasswordResetPhoneNumber({
      body: input?.body as Parameters<
        typeof selected.api.requestPasswordResetPhoneNumber
      >[0]["body"],
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/phone-send-otp" && request.method === "POST") {
    const input = await readJson(request);
    const selected = phoneFixture.profiles.get(input?.profile ?? "phone-default");
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.sendPhoneNumberOTP({
      body: input?.body as Parameters<typeof selected.api.sendPhoneNumberOTP>[0]["body"],
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-signup" && request.method === "POST") {
    const input = await readJson(request);
    const selected = typeof input?.profile === "string" ? otpProfiles.get(input.profile) : auth;
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.signUpEmail({
      body: input?.body as Parameters<typeof selected.api.signUpEmail>[0]["body"],
      headers: new Headers(input?.headers as Record<string, string>),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-send" && request.method === "POST") {
    const input = await readJson(request);
    const selected = typeof input?.profile === "string" ? otpProfiles.get(input.profile) : auth;
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.sendVerificationOTP({
      body: input?.body as Parameters<typeof selected.api.sendVerificationOTP>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      ...(input?.physicalRequest ? { request } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-check" && request.method === "POST") {
    const input = await readJson(request);
    const selected = typeof input?.profile === "string" ? otpProfiles.get(input.profile) : auth;
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.checkVerificationOTP({
      body: input?.body as Parameters<typeof selected.api.checkVerificationOTP>[0]["body"],
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-verify" && request.method === "POST") {
    const input = await readJson(request);
    const selected = typeof input?.profile === "string" ? otpProfiles.get(input.profile) : auth;
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.verifyEmailOTP({
      body: input?.body as Parameters<typeof selected.api.verifyEmailOTP>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-sign-in" && request.method === "POST") {
    const input = await readJson(request);
    const selected = typeof input?.profile === "string" ? otpProfiles.get(input.profile) : auth;
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.signInEmailOTP({
      body: input?.body as Parameters<typeof selected.api.signInEmailOTP>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-reset-request" && request.method === "POST") {
    const input = await readJson(request);
    const selected = typeof input?.profile === "string" ? otpProfiles.get(input.profile) : auth;
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    const args = { body: input?.body as { email: string }, asResponse: true as const };
    if (input?.operation === "forgetPasswordEmailOTP") {
      return selected.api.forgetPasswordEmailOTP(args);
    }
    return selected.api.requestPasswordResetEmailOTP(args);
  }
  if (url.pathname === "/__test/server-api/email-otp-reset" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.resetPasswordEmailOTP({
      body: input?.body as Parameters<typeof auth.api.resetPasswordEmailOTP>[0]["body"],
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-request-change" && request.method === "POST") {
    const input = await readJson(request);
    const selected = otpProfiles.get(input?.profile ?? "passwordless-disabled");
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.requestEmailChangeEmailOTP({
      body: input?.body as Parameters<typeof selected.api.requestEmailChangeEmailOTP>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (
    url.pathname === "/__test/server-api/two-factor-generate-backup" &&
    request.method === "POST"
  ) {
    const input = await readJson(request);
    return auth.api.generateBackupCodes({
      body: input?.body as Parameters<typeof auth.api.generateBackupCodes>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/two-factor-verify-backup" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.verifyBackupCode({
      body: input?.body as Parameters<typeof auth.api.verifyBackupCode>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/two-factor-verify-otp" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.verifyTwoFactorOTP({
      body: input?.body as Parameters<typeof auth.api.verifyTwoFactorOTP>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/two-factor-send-otp" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.sendTwoFactorOTP({
      body: input?.body as Parameters<typeof auth.api.sendTwoFactorOTP>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/two-factor-verify-totp" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.verifyTOTP({
      body: input?.body as Parameters<typeof auth.api.verifyTOTP>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/two-factor-uri" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.getTOTPURI({
      body: input?.body as Parameters<typeof auth.api.getTOTPURI>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/two-factor-disable" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.disableTwoFactor({
      body: input?.body as Parameters<typeof auth.api.disableTwoFactor>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/two-factor-enable" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.enableTwoFactor({
      body: input?.body as Parameters<typeof auth.api.enableTwoFactor>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/passkey-authenticate" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.verifyPasskeyAuthentication({
      body: input?.body as Parameters<typeof auth.api.verifyPasskeyAuthentication>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/passkey-register" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.verifyPasskeyRegistration({
      body: input?.body as Parameters<typeof auth.api.verifyPasskeyRegistration>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/passkey-auth-options" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.generatePasskeyAuthenticationOptions({
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      ...({ body: input?.body, query: input?.query } as object),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/passkey-register-options" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.generatePasskeyRegistrationOptions({
      ...(input?.query !== undefined
        ? {
            query: input.query as Parameters<
              typeof auth.api.generatePasskeyRegistrationOptions
            >[0]["query"],
          }
        : {}),
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/passkey-update" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.updatePasskey({
      body: input?.body as Parameters<typeof auth.api.updatePasskey>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/passkey-delete" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.deletePasskey({
      body: input?.body as Parameters<typeof auth.api.deletePasskey>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/passkey-list" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.listPasskeys({
      body: input?.body,
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    } as any);
  }
  if (url.pathname === "/__test/server-api/device-token" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.deviceToken({
      body: input?.body as Parameters<typeof auth.api.deviceToken>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/device-deny" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.deviceDeny({
      body: input?.body as Parameters<typeof auth.api.deviceDeny>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/device-approve" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.deviceApprove({
      body: input?.body as Parameters<typeof auth.api.deviceApprove>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/device-verify" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.deviceVerify({
      query: input?.query as Parameters<typeof auth.api.deviceVerify>[0]["query"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/device-code" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.deviceCode({
      body: input?.body as Parameters<typeof auth.api.deviceCode>[0]["body"],
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/anonymous-delete" && request.method === "POST") {
    const input = await readJson(request);
    const selected = anonymousProfiles.profiles.get(
      `/__test/profiles/${input?.profile ?? "anonymous-standard"}/api/auth`,
    )!;
    return (selected.api as any).deleteAnonymousUser({
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      ...(input?.body ? { body: input.body } : {}),
      asResponse: true,
    });
  }
  if (
    ["/__test/server-api/anonymous-email", "/__test/server-api/anonymous-social"].includes(
      url.pathname,
    ) &&
    request.method === "POST"
  ) {
    const input = await readJson(request);
    const selected = anonymousProfiles.profiles.get(
      `/__test/profiles/${input?.profile ?? "anonymous-standard"}/api/auth`,
    )!;
    const operation = url.pathname.endsWith("anonymous-social")
      ? "signInSocial"
      : input?.action === "sign-in"
        ? "signInEmail"
        : "signUpEmail";
    return (selected.api as any)[operation]({
      body: input?.body,
      headers: new Headers(input?.headers as Record<string, string>),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/anonymous-sign-in" && request.method === "POST") {
    const input = await readJson(request);
    const selected = anonymousProfiles.profiles.get(
      `/__test/profiles/${input?.profile ?? "anonymous-standard"}/api/auth`,
    )!;
    return (selected.api as any).signInAnonymous({
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/username-sign-in" && request.method === "POST") {
    const input = await readJson(request);
    const selected = signupPolicyFixture.profiles.get(input?.profile ?? "signup-username")!;
    return (selected.api as any).signInUsername({
      body: input?.body,
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/username-available" && request.method === "POST") {
    const input = await readJson(request);
    const selected = signupPolicyFixture.profiles.get(input?.profile ?? "signup-username")!;
    return (selected.api as any).isUsernameAvailable({ body: input?.body, asResponse: true });
  }
  if (url.pathname === "/__test/server-api/multi-session-revoke" && request.method === "POST") {
    const input = await readJson(request);
    const selected = multipleSessionFixture.profiles.get(
      `/__test/profiles/${input?.profile ?? "multi-session"}/api/auth`,
    )!;
    return (selected.api as any).revokeDeviceSession({
      body: input?.body,
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/multi-session-select" && request.method === "POST") {
    const input = await readJson(request);
    const selected = multipleSessionFixture.profiles.get(
      `/__test/profiles/${input?.profile ?? "multi-session"}/api/auth`,
    )!;
    return (selected.api as any).setActiveSession({
      body: input?.body,
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/multi-session-list" && request.method === "POST") {
    const input = await readJson(request);
    const selected = multipleSessionFixture.profiles.get(
      `/__test/profiles/${input?.profile ?? "multi-session"}/api/auth`,
    )!;
    return (selected.api as any).listDeviceSessions({
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      ...(input?.originalRequest ? { request } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/magic-link-verify" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.magicLinkVerify({
      query: input?.query as Parameters<typeof auth.api.magicLinkVerify>[0]["query"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      ...(input?.originalRequest ? { request } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/magic-link-sign-in" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.signInMagicLink({
      body: input?.body as Parameters<typeof auth.api.signInMagicLink>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      ...(input?.originalRequest ? { request } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-change" && request.method === "POST") {
    const input = await readJson(request);
    const selected = otpProfiles.get(input?.profile ?? "passwordless-disabled");
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.changeEmailEmailOTP({
      body: input?.body as Parameters<typeof selected.api.changeEmailEmailOTP>[0]["body"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/email-otp-get" && request.method === "POST") {
    const input = await readJson(request);
    const selected = typeof input?.profile === "string" ? otpProfiles.get(input.profile) : auth;
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.getVerificationOTP({
      query: input?.query as Parameters<typeof selected.api.getVerificationOTP>[0]["query"],
      asResponse: true,
    });
  }
  if (url.pathname === "/__test/server-api/api-key-get" && request.method === "POST") {
    const input = await readJson(request);
    return auth.api.getApiKey({
      query: input?.query as Parameters<typeof auth.api.getApiKey>[0]["query"],
      ...(input?.headers ? { headers: new Headers(input.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (
    url.pathname === "/__test/server-api/organization-set-active-team" &&
    request.method === "POST"
  ) {
    const body = await readJson(request);
    const selected = teamProfiles.get(
      typeof body?.profile === "string" ? body.profile : "org-teams-no-default",
    )?.auth;
    if (!selected) return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    return selected.api.setActiveTeam({
      body: body?.body as Parameters<typeof selected.api.setActiveTeam>[0]["body"],
      ...(body?.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
      asResponse: true,
    });
  }
  if (
    url.pathname === "/__test/server-api/organization-feature-surface" &&
    request.method === "POST"
  ) {
    const input = await readJson(request);
    const selected = [...teamProfiles.entries()].find(([name]) => name === input?.profile)?.[1]
      .auth;
    if (!selected) {
      return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    }
    const operations = [
      "createTeam",
      "updateTeam",
      "removeTeam",
      "listOrganizationTeams",
      "listUserTeams",
      "listTeamMembers",
      "setActiveTeam",
      "addTeamMember",
      "removeTeamMember",
      "createOrgRole",
      "getOrgRole",
      "listOrgRoles",
      "deleteOrgRole",
      "updateOrgRole",
    ];
    return jsonResponse(
      {
        operations: Object.fromEntries(
          operations.map((name) => [
            name,
            typeof (selected.api as unknown as Record<string, unknown>)[name] === "function",
          ]),
        ),
      },
      { headers: { "content-type": "application/json" } },
    );
  }
  if (url.pathname === "/__test/organization-api" && request.method === "POST") {
    const body = await readJson(request);
    const profileName = typeof body?.profile === "string" ? body.profile : "org-teams";
    const selected = [...teamProfiles.entries()].find(([name]) => name === profileName)?.[1].auth;
    if (!selected) {
      return jsonResponse({ message: "Unknown fixture profile" }, { status: 400 });
    }
    try {
      if (body?.operation === "server-list-team-members") {
        const response = await selected.api.listTeamMembers({
          ...(Object.hasOwn(body, "query")
            ? { query: body.query as Parameters<typeof selected.api.listTeamMembers>[0]["query"] }
            : {}),
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-list-user-teams") {
        const response = await selected.api.listUserTeams({
          ...(Object.hasOwn(body, "query")
            ? { query: body.query as Parameters<typeof selected.api.listUserTeams>[0]["query"] }
            : {}),
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-remove-team-member") {
        const response = await selected.api.removeTeamMember({
          body: body.body as Parameters<typeof selected.api.removeTeamMember>[0]["body"],
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-add-team-member") {
        const response = await selected.api.addTeamMember({
          body: body.body as Parameters<typeof selected.api.addTeamMember>[0]["body"],
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-update-team") {
        const response = await selected.api.updateTeam({
          body: body.body as Parameters<typeof selected.api.updateTeam>[0]["body"],
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-remove-team") {
        const response = await selected.api.removeTeam({
          body: body.body as Parameters<typeof selected.api.removeTeam>[0]["body"],
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-create-team") {
        const response = await selected.api.createTeam({
          body: body.body as Parameters<typeof selected.api.createTeam>[0]["body"],
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-update-role") {
        const response = await selected.api.updateOrgRole({
          body: body.body as Parameters<typeof selected.api.updateOrgRole>[0]["body"],
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-delete-role") {
        const response = await selected.api.deleteOrgRole({
          body: body.body as Parameters<typeof selected.api.deleteOrgRole>[0]["body"],
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-list-roles") {
        const response = await selected.api.listOrgRoles({
          ...(Object.hasOwn(body, "query")
            ? { query: body.query as Parameters<typeof selected.api.listOrgRoles>[0]["query"] }
            : {}),
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-get-role") {
        const response = await selected.api.getOrgRole({
          ...(Object.hasOwn(body, "query")
            ? { query: body.query as Parameters<typeof selected.api.getOrgRole>[0]["query"] }
            : {}),
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "server-create-role") {
        const response = await selected.api.createOrgRole({
          body: body.body as Parameters<typeof selected.api.createOrgRole>[0]["body"],
          ...(body.headers ? { headers: new Headers(body.headers as Record<string, string>) } : {}),
          asResponse: true,
        });
        return jsonResponse(await response.json(), { status: response.status });
      }
      if (body?.operation === "set-team-storage" && typeof body.teamId === "string") {
        if (body.restore) {
          const original = teamStorageBackups.get(body.teamId)!;
          database.prepare("DELETE FROM team WHERE id=?").run(body.teamId);
          database
            .prepare(
              "INSERT INTO team(id,organizationId,name,createdAt,updatedAt,memberCount) VALUES (?,?,?,?,?,?)",
            )
            .run(
              original.id,
              original.organizationId,
              original.name,
              original.createdAt,
              original.updatedAt,
              original.memberCount,
            );
        } else {
          const original = database
            .prepare("SELECT * FROM team WHERE id=?")
            .get(body.teamId) as Record<string, unknown>;
          teamStorageBackups.set(body.teamId, original);
          if (typeof body.organizationId === "string") {
            database
              .prepare("UPDATE team SET organizationId=? WHERE id=?")
              .run(body.organizationId, body.teamId);
          } else database.prepare("DELETE FROM team WHERE id=?").run(body.teamId);
        }
        return jsonResponse({ changed: true });
      }
      if (
        body?.operation === "seed-stray-team-member" &&
        typeof body.teamId === "string" &&
        typeof body.userId === "string"
      ) {
        const { adapter } = await selected.$context;
        await adapter.create({
          model: "teamMember",
          data: { teamId: body.teamId, userId: body.userId, createdAt: new Date() },
        });
        database.prepare("UPDATE team SET memberCount=memberCount+1 WHERE id=?").run(body.teamId);
        return jsonResponse({ inserted: true });
      }
      if (body?.operation === "team-config-evidence" && typeof body.organizationId === "string") {
        return jsonResponse(teamConfigEvidence(database, body.organizationId));
      }
      if (body?.operation === "numeric-events" && typeof body.organizationId === "string") {
        return jsonResponse(numericPolicyEvents.get(body.organizationId) ?? []);
      }
      if (body?.operation === "orphan-organization" && typeof body.organizationId === "string") {
        const row = database
          .prepare("SELECT id FROM organization WHERE id=?")
          .get(body.organizationId);
        if (!row) {
          return jsonResponse({ message: "Organization not found" }, { status: 400 });
        }
        database.prepare("DELETE FROM organization WHERE id=?").run(body.organizationId);
        return jsonResponse({ removed: true });
      }
      if (body?.operation === "role-policy" && typeof body.organizationId === "string") {
        if (
          profileName !== "org-roles-callback" ||
          !database.prepare("SELECT id FROM organization WHERE id=?").get(body.organizationId)
        ) {
          return jsonResponse({ message: "Role policy organization not found" }, { status: 400 });
        }
        if (body.stage === "arm") {
          if (rolePolicyBarriers.has(body.organizationId)) {
            return jsonResponse({ message: "Role policy already armed" }, { status: 400 });
          }
          const entered = Promise.withResolvers<void>();
          const released = Promise.withResolvers<void>();
          rolePolicyBarriers.set(body.organizationId, {
            entered: entered.promise,
            enter: entered.resolve,
            released: released.promise,
            release: released.resolve,
          });
        } else if (body.stage === "wait") {
          const barrier = rolePolicyBarriers.get(body.organizationId);
          if (!barrier) {
            return jsonResponse({ message: "Role policy is not armed" }, { status: 400 });
          }
          await waitForRolePolicy(barrier.entered, "Role policy entry timed out");
        } else if (body.stage === "release") {
          const barrier = rolePolicyBarriers.get(body.organizationId);
          if (!barrier) {
            return jsonResponse({ message: "Role policy is not armed" }, { status: 400 });
          }
          rolePolicyBarriers.delete(body.organizationId);
          barrier.release();
        } else {
          return jsonResponse({ message: "Invalid role policy stage" }, { status: 400 });
        }
        return jsonResponse({ organizationId: body.organizationId, stage: body.stage });
      }
      if (
        body?.operation === "stored-role" &&
        typeof body.organizationId === "string" &&
        typeof body.roleId === "string"
      ) {
        const { adapter } = await selected.$context;
        const role = await adapter.findOne<Record<string, unknown>>({
          model: "organizationRole",
          where: [
            { field: "organizationId", value: body.organizationId },
            { field: "id", value: body.roleId },
          ],
        });
        return jsonResponse(
          role
            ? {
                role: role.role,
                permission: role.permission,
                updatedAt: role.updatedAt ?? null,
              }
            : null,
        );
      }
      if (
        body?.operation === "seed-role" &&
        typeof body.organizationId === "string" &&
        typeof body.role === "string" &&
        (typeof body.permissionJson === "string" ||
          (body.permission && typeof body.permission === "object"))
      ) {
        const permissionJson = body.permissionJson ?? JSON.stringify(body.permission);
        if (
          typeof permissionJson !== "string" ||
          (body.permission !== undefined &&
            JSON.stringify(JSON.parse(permissionJson)) !== JSON.stringify(body.permission))
        ) {
          return jsonResponse({ message: "Legacy permission mismatch" }, { status: 400 });
        }
        const { adapter } = await selected.$context;
        if (
          !(await adapter.findOne({
            model: "organization",
            where: [{ field: "id", value: body.organizationId }],
          }))
        ) {
          return jsonResponse({ message: "Organization not found" }, { status: 400 });
        }
        const role = await adapter.create<Record<string, unknown>>({
          model: "organizationRole",
          data: {
            organizationId: body.organizationId,
            role: body.role,
            permission: permissionJson,
            createdAt: typeof body.createdAt === "string" ? new Date(body.createdAt) : new Date(),
          },
        });
        return jsonResponse({
          roleId: role.id,
          organizationId: role.organizationId,
          role: role.role,
        });
      }
      if (
        body?.operation === "set-member-role" &&
        typeof body.organizationId === "string" &&
        typeof body.memberId === "string" &&
        typeof body.role === "string"
      ) {
        const { adapter } = await selected.$context;
        const where = [
          { field: "organizationId", value: body.organizationId },
          { field: "id", value: body.memberId },
        ];
        const member = await adapter.findOne<Record<string, unknown>>({ model: "member", where });
        if (!member) {
          return jsonResponse({ message: "Member not found" }, { status: 400 });
        }
        const updated = await adapter.update<Record<string, unknown>>({
          model: "member",
          where,
          update: { role: body.role },
        });
        if (!updated) {
          throw new Error("Member role update failed");
        }
        return jsonResponse({
          memberId: updated.id,
          organizationId: updated.organizationId,
          role: updated.role,
        });
      }
      if (body?.operation === "list-user-invitations" && typeof body.email === "string") {
        return jsonResponse(
          await selected.api.listUserInvitations({ query: { email: body.email } }),
        );
      }
      if (
        body?.operation === "create-team" &&
        typeof body.organizationId === "string" &&
        typeof body.name === "string"
      ) {
        return jsonResponse(
          await selected.api.createTeam({
            body: { organizationId: body.organizationId, name: body.name },
            ...(body.authority === "headers" ? { headers: request.headers } : {}),
          }),
        );
      }
      if (
        body?.operation === "seed-member" &&
        typeof body.organizationId === "string" &&
        typeof body.id === "string" &&
        typeof body.email === "string" &&
        typeof body.name === "string"
      ) {
        const { adapter } = await selected.$context;
        const user = await adapter.create<Record<string, unknown>>({
          model: "user",
          forceAllowId: true,
          data: {
            id: body.id,
            email: body.email,
            name: body.name,
            emailVerified: true,
            createdAt: new Date(),
            updatedAt: new Date(),
          },
        });
        const member = await selected.api.addMember({
          body: { organizationId: body.organizationId, userId: String(user.id), role: "member" },
        });
        return jsonResponse({ userId: user.id, memberId: member.id });
      }
      if (
        body?.operation === "remove-team" &&
        typeof body.organizationId === "string" &&
        typeof body.teamId === "string"
      ) {
        return jsonResponse(
          await selected.api.removeTeam({
            body: { organizationId: body.organizationId, teamId: body.teamId },
            ...(body.authority === "headers" ? { headers: request.headers } : {}),
          }),
        );
      }
      return jsonResponse({ message: "Invalid organization operation" }, { status: 400 });
    } catch (error) {
      if (error instanceof APIError) {
        return jsonResponse(
          body?.authority === "headers" ? { status: error.statusCode } : (error.body ?? null),
          { status: error.statusCode },
        );
      }
      throw error;
    }
  }
}

const RESET_MODELS = [
  "twoFactor",
  "deviceCode",
  "passkey",
  "apikey",
  "invitation",
  "member",
  "organization",
  "verification",
  "account",
  "session",
  "user",
] as const;

async function resetDatabaseState() {
  await deviceGrant.reset();
  const { adapter } = await teamProfiles.get("org-teams")!.auth.$context;
  for (const model of ["teamMember", "team"]) {
    await adapter.deleteMany({ model, where: [] });
  }
  const roleAdapter = (await teamProfiles.get("org-teams-dynamic")!.auth.$context).adapter;
  await roleAdapter.deleteMany({ model: "organizationRole", where: [] });
  for (const model of RESET_MODELS) {
    await authContext.adapter.deleteMany({
      model,
      where: [],
    });
  }
  const context = await jwtProfiles.get("jwt-default")!.auth.$context;
  await context.adapter.deleteMany({ model: "jwks", where: [] });
  for (const table of [
    "oauthAccessToken",
    "oauthRefreshToken",
    "oauthClientAssertion",
    "oauthConsent",
    "oauthClientResource",
    "oauthResource",
    "oauthClient",
    "ssoProvider",
  ]) {
    database.prepare(`DELETE FROM "${table}"`).run();
  }
  // Application-owned keys of the custom-adapter JWT keyring profiles.
  database.prepare("DELETE FROM fixtureJwtKeyring").run();
  database.prepare("DELETE FROM application_delete_receipts").run();
}

/** Row counts of every non-empty table; the scenario runner requires none after reset. */
function databaseResidue() {
  const tables = database
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .all() as { name: string }[];
  const residue: Record<string, number> = {};
  for (const { name } of tables) {
    const { n } = database
      .prepare(`SELECT count(*) AS n FROM "${name.replaceAll('"', '""')}"`)
      .get() as {
      n: number;
    };
    if (n > 0) {
      residue[name] = n;
    }
  }
  return residue;
}

function controlRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
async function oneTimeTokenControl(request: Request, url: URL): Promise<Response | undefined> {
  if (url.pathname === "/__test/server-api/one-time-token" && request.method === "POST") {
    const input = (await readJson(request)) as any;
    const auth = ottProfiles.get(input.profile as (typeof OTT_PROFILE_NAMES)[number])?.auth;
    if (!auth) {
      return new Response(null, { status: 404 });
    }
    return input.action === "verify"
      ? auth.api.verifyOneTimeToken({ body: input.body, asResponse: true })
      : auth.api.signUpEmail({ body: input.body, asResponse: true });
  }
  if (url.pathname !== "/__test/one-time-token" || request.method !== "POST") {
    return;
  }
  const body: unknown = await readJson(request);
  if (!controlRecord(body)) {
    return jsonResponse({ message: "invalid server operation" }, { status: 400 });
  }
  if (body.operation === "callbacks") {
    if (typeof body.mode === "string") {
      ottCallbackState.mode = body.mode;
      ottCallbackState.events = [];
    }
    return jsonResponse({ events: ottCallbackState.events });
  }
  if (body.operation === "generate-endpoint") {
    const selected = ottProfiles.get("ott-custom-callback")!.auth;
    try {
      return jsonResponse(await selected.api.generateOneTimeToken({ headers: request.headers }));
    } catch (error) {
      return jsonResponse(
        error instanceof APIError
          ? { status: error.statusCode, ordinary: false, message: error.message }
          : { status: 500, ordinary: true, message: null },
      );
    }
  }
  const selected = ottProfiles.get(
    typeof body.profile === "string"
      ? (body.profile as (typeof OTT_PROFILE_NAMES)[number])
      : "ott-default",
  )?.auth;
  if (!selected || body.operation !== "generate") {
    return jsonResponse({ message: "invalid server operation" }, { status: 400 });
  }
  return jsonResponse(await selected.api.generateOneTimeToken({ headers: request.headers }));
}

const openApiInstances = openApiProfiles(PORT, database);
const oauthProviderMetadata = oauthProviderDiscovery(`http://localhost:${PORT}`);
const oauthDiscoveryControl = oauthProviderDiscoveryControl(`http://localhost:${PORT}`);
const oauthResourceMetadata = oauthResourceMetadataFixture(`http://localhost:${PORT}`);
const mcpResource = "https://mcp.fixture.test/mcp/";
const createMcpAuth = () =>
  betterAuth({
    ...authOptions,
    plugins: [
      jwt({ jwt: { issuer: "https://issuer.fixture.test/mcp" } }),
      mcp({
        loginPage: "/login",
        consentPage: "/consent",
        resource: mcpResource,
        scopes: ["openid", "offline_access", "mcp:read"],
        resources: [{ identifier: mcpResource, dpopBoundAccessTokensRequired: true }],
      }),
    ],
  });
const mcpAuth = createMcpAuth();
const mcpAdmission = mcpAdmissionFixture(createMcpAuth, authOptions.baseURL);
const expoFixture = expoFixtures(authOptions);
const electron = electronFixture(authOptions);
const stripe = stripeFixture(authOptions);
const memory = memoryAdapterFixture(authOptions);
const cimdDiscovery = cimdDiscoveryFixture(authOptions);
const oauthClients = await oauthClientFixture(authOptions);
const ssoControl = await ssoFixture(authOptions);
const ssoMemory = ssoMemoryFixture(authOptions);
const scimMemory = scimMemoryFixture(authOptions, "scim-memory");
const scimNoDatabase = scimMemoryFixture(authOptions, "scim-no-db");
const oauthMemory = oauthMemoryFixture(authOptions);
let scimControl: ReturnType<typeof scimFixture> | undefined;
const ssoDateControl = await ssoDateFixture(authOptions);

const passkeyControls = passkeyFixture(database);
const providerFixtureFetch = globalThis.fetch.bind(globalThis);
globalThis.fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : input);
  if (url.origin === authOptions.baseURL && url.pathname.startsWith("/__test/captcha-verify/")) {
    // Keep the verifier's abort signal out of the provider wrappers' Request clone chains.
    return originalFetch(input, init);
  }
  return providerFixtureFetch(input, init);
};

const server = await serveFixture({
  port: PORT,
  // Fixture bodies intentionally pause for eleven seconds after headers. The
  // transport must outlive that proof; the auth verifier retains its own timeout.
  idleTimeout: 60,
  async fetch(request) {
    await capturePasswordlessRequest(request);
    try {
      const url = new URL(request.url);
      if (url.pathname === "/api/auth/__test/fetch-metadata" && request.method === "POST") {
        const { isBrowserFetchRequest } = await import("@better-auth/core/utils/fetch-metadata");
        const inputs = (await request.json()) as ([string, string][] | null)[];
        return Response.json(inputs.map((headers) => isBrowserFetchRequest(headers ? new Headers(headers) : null)));
      }
      if (url.pathname === "/api/auth/__test/placeholder-email" && request.method === "POST") {
        const { createPlaceholderEmail } = await import("@better-auth/core/utils/email");
        const inputs = (await request.json()) as [string, string][];
        return Response.json(inputs.map(([identifier, namespace]) => {
          try {
            return { value: createPlaceholderEmail({ identifier, namespace }) };
          } catch (error) {
            if (!(error instanceof TypeError)) throw error;
            return { error: error.message };
          }
        }));
      }
      if (url.pathname === "/api/auth/__test/ip-utilities" && request.method === "POST") {
        const { createRateLimitKey, findInvalidTrustedProxies, getIPFromHeader, isValidIP, normalizeIP } =
          await import("@better-auth/core/utils/ip");
        type Probe =
          | { operation: "valid"; value: string }
          | { operation: "normalize"; value: string; prefix?: number }
          | { operation: "header"; value: string; prefix?: number; trustedProxies: string[] }
          | { operation: "invalidProxies"; entries: string[] }
          | { operation: "rateKey"; ip: string; path: string };
        const probes = (await request.json()) as Probe[];
        return Response.json(probes.map((probe) => {
          switch (probe.operation) {
            case "valid": return isValidIP(probe.value);
            case "normalize": return normalizeIP(probe.value, { ipv6Subnet: probe.prefix });
            case "header": return getIPFromHeader(probe.value, {
              ipv6Subnet: probe.prefix,
              trustedProxies: probe.trustedProxies,
            });
            case "invalidProxies": return findInvalidTrustedProxies(probe.entries);
            case "rateKey": return createRateLimitKey(probe.ip, probe.path);
          }
        }));
      }
      if (url.pathname === "/api/auth/__test/base-url-utilities" && request.method === "POST") {
        return baseUrlUtilities(request);
      }
      if (url.pathname === "/api/auth/__test/host-classification" && request.method === "POST") {
        const { classifyHost, isLoopbackHost, isLoopbackIP, isPublicRoutableHost } =
          await import("@better-auth/core/utils/host");
        const hosts = (await request.json()) as string[];
        return Response.json(hosts.map((host) => ({
          classification: classifyHost(host),
          loopbackHost: isLoopbackHost(host),
          loopbackIp: isLoopbackIP(host),
          publiclyRoutable: isPublicRoutableHost(host),
        })));
      }
      if (url.pathname === "/api/auth/__test/string-casing" && request.method === "POST") {
        const { capitalizeFirstLetter, toCamelCase, toKebabCase, toPascalCase, toSnakeCase } =
          await import("@better-auth/core/utils/string");
        const inputs = (await request.json()) as string[];
        return Response.json(inputs.map((input) => ({
          capitalized: capitalizeFirstLetter(input),
          camel: toCamelCase(input),
          kebab: toKebabCase(input),
          pascal: toPascalCase(input),
          snake: toSnakeCase(input),
        })));
      }
      if (url.pathname === "/api/auth/__test/access-utilities" && request.method === "POST") {
        const { createAccessControl, role } = await import("better-auth/plugins/access");
        type Connector = "AND" | "OR";
        type Actions = string[] | { actions: string[]; connector: Connector };
        type Probe = {
          declared?: Record<string, string[]>;
          grants: Record<string, string[]>;
          request: [string, Actions][];
          connector?: Connector;
        };
        const probes = (await request.json()) as Probe[];
        return Response.json(probes.map(({ declared, grants, request, connector }) => {
          const configured = declared ? createAccessControl(declared).newRole(grants) : role(grants);
          return configured.authorize(Object.fromEntries(request), connector);
        }));
      }
      if (url.pathname === "/api/auth/__test/cookie-utilities" && request.method === "POST") {
        const {
          applySetCookies,
          getChunkedCookie,
          getSessionCookie,
          parseCookies,
          parseSetCookieHeader,
          setRequestCookie,
          stripSecureCookiePrefix,
          toCookieOptions,
        } = await import("better-auth/cookies");
        const { parseCookies: parseEndpointCookies } = await import("better-call");
        type Probe =
          | { operation: "parse"; header: string }
          | { operation: "chunked"; header: string | null; name: string }
          | { operation: "set"; header: string | null; name: string; value: string }
          | { operation: "stripPrefix"; name: string }
          | { operation: "session"; header: string | null; prefix?: string; name?: string }
          | { operation: "setCookieDetails"; header: string }
          | { operation: "mergeSetCookies"; header: string | null; values: string[] };
        const probes = (await request.json()) as Probe[];
        return Response.json(probes.map((probe) => {
          if (probe.operation === "parse") return [...parseCookies(probe.header)];
          if (probe.operation === "stripPrefix") return stripSecureCookiePrefix(probe.name);
          if (probe.operation === "setCookieDetails") {
            const normalize = (attributes: object) => Object.fromEntries(
              Object.entries(attributes).map(([name, value]) => [name, value instanceof Date ? value.valueOf() : value]),
            );
            return [...parseSetCookieHeader(probe.header)].map(([name, attributes]) => [
              name, normalize(attributes), normalize(toCookieOptions(attributes)),
            ]);
          }
          const headers = new Headers(probe.header === null ? {} : { cookie: probe.header });
          if (probe.operation === "session") {
            return getSessionCookie(headers, { cookiePrefix: probe.prefix, cookieName: probe.name });
          }
          if (probe.operation === "mergeSetCookies") {
            applySetCookies(headers, probe.values);
            return headers.get("cookie");
          }
          if (probe.operation === "set") {
            setRequestCookie(headers, probe.name, probe.value);
            return headers.get("cookie");
          }
          const base = parseEndpointCookies(headers.get("cookie") ?? "");
          const context = {
            headers,
            getCookie: (name: string) => base.get(name) || null,
          } as Parameters<typeof getChunkedCookie>[0];
          return getChunkedCookie(context, probe.name);
        }));
      }
      if (url.pathname === "/api/auth/__test/url-utilities" && request.method === "POST") {
        const { appendQueryParams, isSafeUrlScheme, normalizePathname } =
          await import("@better-auth/core/utils/url");
        const {
          isNativePrivateUseRedirectUri,
          isReverseDomainPrivateUseRedirectUri,
          RedirectUriSyntaxSchema,
          SafeUrlSchema,
        } = await import("@better-auth/core/utils/redirect-uri");
        type Probe =
          | { operation: "append"; input: string; pairs: [string, string][] }
          | { operation: "normalize"; input: string; basePath: string }
          | {
              operation:
                | "safeScheme"
                | "safeUri"
                | "redirectSyntax"
                | "nativePrivateUse"
                | "reverseDomainPrivateUse";
              input: string;
            };
        const probes = (await request.json()) as Probe[];
        return Response.json(
          probes.map((probe) => {
            switch (probe.operation) {
              case "append":
                try {
                  return appendQueryParams(probe.input, new URLSearchParams(probe.pairs));
                } catch (error) {
                  if (!(error instanceof TypeError)) throw error;
                  return { error: error.message };
                }
              case "normalize":
                return normalizePathname(probe.input, probe.basePath);
              case "safeScheme":
                return isSafeUrlScheme(probe.input);
              case "safeUri":
                return SafeUrlSchema.safeParse(probe.input).success;
              case "redirectSyntax":
                return RedirectUriSyntaxSchema.safeParse(probe.input).success;
              case "nativePrivateUse":
                return isNativePrivateUseRedirectUri(new URL(probe.input));
              case "reverseDomainPrivateUse":
                return isReverseDomainPrivateUseRedirectUri(new URL(probe.input));
            }
          }),
        );
      }
      if (
        url.pathname === "/.well-known/oauth-protected-resource" ||
        url.pathname === "/.well-known/oauth-protected-resource/mcp"
      ) {
        return mcpAuth.handler(request);
      }
      if (url.pathname === "/api/auth/__test/redis-storage" && request.method === "GET") {
        return redisStorageFixture(url);
      }
      if (
        url.pathname === "/api/auth/__test/redis-storage/diagnostics" &&
        request.method === "GET"
      ) {
        return await secondaryStorageDiagnosticsFixture();
      }
      if (url.pathname === "/api/auth/__test/redis-storage/scan" && request.method === "GET") {
        return redisScanFixture(url, request.headers);
      }
      if (url.pathname === "/api/auth/__test/test-utils" && request.method === "GET") {
        return testUtilsFixture(authOptions);
      }
      if (url.pathname === "/api/auth/__test/test-utils/defaults" && request.method === "GET") {
        return testUtilsDefaults(authOptions);
      }
      if (url.pathname === "/api/auth/__test/release-classification" && request.method === "POST") {
        return releaseClassificationFixture(request);
      }
      if (
        url.pathname === "/api/auth/__test/release-conventional-header" &&
        request.method === "POST"
      ) {
        return releaseConventionalHeaderFixture(request);
      }
      if (url.pathname === "/api/auth/__test/adapter-generated-rows" && request.method === "GET") {
        return adapterGeneratedRowsFixture();
      }
      if (url.pathname === "/api/auth/__test/adapter-transactions" && request.method === "GET") {
        return adapterTransactionsFixture();
      }
      if (
        url.pathname === "/api/auth/__test/adapter-case-insensitive" &&
        request.method === "GET"
      ) {
        return adapterCaseInsensitiveFixture();
      }
      if (url.pathname === "/api/auth/__test/adapter-bundled-memory" && request.method === "GET") {
        return adapterBundledMemoryFixture();
      }
      if (url.pathname === "/api/auth/__test/database-limits" && request.method === "GET") {
        return databaseLimitsFixture(authOptions, url);
      }
      if (url.pathname === "/api/auth/__test/adapter-suite" && request.method === "GET") {
        return adapterSuiteFixture();
      }
      if (url.pathname === "/api/auth/__test/auto-changeset" && request.method === "POST") {
        return autoChangesetFixture(request);
      }
      if (url.pathname === "/api/auth/__test/release-rewrite" && request.method === "POST") {
        return releaseRewriteFixture(request);
      }
      if (url.pathname === "/api/auth/__test/release-collection" && request.method === "GET") {
        return releaseCollectionFixture();
      }
      if (
        url.pathname === "/api/auth/__test/release-collection/pinned-checks" &&
        request.method === "GET"
      ) {
        return pinnedReleaseChecksFixture();
      }
      if (
        url.pathname === "/api/auth/__test/release-collection/pinned-history" &&
        request.method === "GET"
      ) {
        return pinnedReleaseCollectionFixture();
      }
      if (url.pathname === "/api/auth/__test/release-render" && request.method === "POST") {
        return releaseRenderFixture(request);
      }
      if (url.pathname === "/api/auth/__test/release-history" && request.method === "GET") {
        return releaseHistoryFixture();
      }
      if (url.pathname === "/api/auth/__test/release-comment" && request.method === "POST") {
        return releaseCommentFixture(request);
      }
      if (url.pathname === "/api/auth/__test/cli-check" && request.method === "GET") {
        return cliCheckFixture();
      }
      const configCheckArea = /^\/api\/auth\/__test\/cli-config-check\/([^/]+)$/.exec(
        url.pathname,
      )?.[1];
      if (configCheckArea && request.method === "GET") {
        return cliConfigCheckFixture(configCheckArea);
      }
      const projectCommands = /^\/api\/auth\/__test\/cli-project-commands\/([^/]+)$/.exec(
        url.pathname,
      );
      if (projectCommands?.[1] && request.method === "GET") {
        return cliProjectCommandsFixture(projectCommands[1]);
      }
      if (url.pathname === "/api/auth/__test/cli-secret" && request.method === "GET") {
        return cliSecretFixture();
      }
      if (url.pathname === "/api/auth/__test/cli-info" && request.method === "GET") {
        return cliInfoFixture(url.searchParams.get("case"));
      }
      if (url.pathname === "/api/auth/__test/test-utils/cleanup" && request.method === "GET") {
        return testUtilsCleanup();
      }
      if (url.pathname === "/api/auth/__test/telemetry/auth-config" && request.method === "GET") {
        return telemetryAuthConfigFixture();
      }
      if (url.pathname === "/api/auth/__test/telemetry/system" && request.method === "GET") {
        return telemetrySystemFixture();
      }
      if (url.pathname === "/api/auth/__test/telemetry/runtime" && request.method === "GET") {
        return telemetryRuntimeFixture();
      }
      if (url.pathname === "/api/auth/__test/telemetry/containers" && request.method === "GET") {
        return telemetryContainerFixture();
      }
      if (url.pathname === "/api/auth/__test/telemetry/vendors" && request.method === "GET") {
        return telemetryVendorFixture();
      }
      if (url.pathname === "/api/auth/__test/telemetry/fingerprints" && request.method === "GET") {
        return telemetryFingerprintFixture();
      }
      if (url.pathname === "/api/auth/__test/telemetry/projects" && request.method === "GET") {
        return telemetryProjectFixture();
      }
      if (url.pathname === "/api/auth/__test/telemetry" && request.method === "GET") {
        return url.searchParams.get("transport") === "http"
          ? telemetryTransportFixture()
          : telemetryFixture();
      }
      if (url.pathname === "/api/auth/__test/instrumentation" && request.method === "GET") {
        return instrumentationFixture(authOptions, url.searchParams.get("transport"));
      }
      if (url.pathname === "/api/auth/__test/schema-validation" && request.method === "GET") {
        return schemaValidationFixture(authOptions);
      }
      if (url.pathname === "/api/auth/__test/request-state" && request.method === "GET") {
        return requestStateFixture(authOptions, url.origin);
      }
      if (url.pathname === "/api/auth/__test/startup-diagnostics" && request.method === "GET") {
        return startupDiagnosticsFixture(authOptions);
      }
      if (url.pathname === "/api/auth/__test/context-defaults" && request.method === "POST") {
        return contextDefaultsFixture(request, authOptions.secret);
      }
      if (url.pathname === "/api/auth/__test/i18n/direct" && request.method === "POST") {
        const { callbackLocale, ...options } = (await request.json()) as Parameters<
          typeof i18n
        >[0] & { callbackLocale?: string };
        const plugin = i18n({
          ...options,
          ...(callbackLocale === undefined
            ? {}
            : {
                detection: ["callback"],
                getLocale: (ctx) => (ctx.request === undefined ? callbackLocale : null),
              }),
        });
        const auth = betterAuth({
          baseURL: "http://localhost:3000",
          secret: authOptions.secret,
          emailAndPassword: { enabled: true },
          rateLimit: { enabled: false },
          plugins: [plugin],
        });
        return auth.api.signInEmail({
          body: { email: "missing@example.test", password: "wrongpassword" },
          asResponse: true,
        });
      }
      if (url.pathname === "/api/auth/__test/i18n/options" && request.method === "POST") {
        const input = (await request.json()) as Parameters<typeof i18n>[0];
        try {
          const { options } = i18n(input);
          return Response.json({
            defaultLocale: options.defaultLocale,
            detection: options.detection,
            localeCookie: options.localeCookie,
            userLocaleField: options.userLocaleField,
          });
        } catch (error) {
          if (!(error instanceof Error)) throw error;
          return Response.json({ error: error.message });
        }
      }
      if (url.pathname === "/api/auth/__test/i18n/dictionaries" && request.method === "GET") {
        const checksums = Object.fromEntries(
          Object.entries(locales).map(([locale, dictionary]) => {
            const sorted = Object.fromEntries(
              Object.keys(dictionary)
                .sort()
                .map((key) => [key, dictionary[key as keyof typeof dictionary]]),
            );
            return [
              locale,
              createFixtureHash("sha256").update(JSON.stringify(sorted)).digest("base64url"),
            ];
          }),
        );
        return Response.json(checksums);
      }
      if (url.pathname === "/api/auth/__test/oauth-authorization-urls" && request.method === "POST") {
        return oauthAuthorizationUrls(request);
      }
      if (url.pathname === "/api/auth/__test/secret-rotation" && request.method === "POST") {
        return secretRotation(request);
      }
      if (url.pathname === "/api/auth/__test/oauth-request-values" && request.method === "POST") {
        return oauthRequestValues(request);
      }
      if (url.pathname === "/__test/cimd/validate" && request.method === "POST") {
        return cimdValidation(request);
      }
      const discovered = await cimdDiscovery(request, url);
      if (discovered) return discovered;
      const expoResponse = await expoFixture(request, url.pathname);
      if (expoResponse) return expoResponse;
      const electronResponse = await electron(request, url.pathname);
      if (electronResponse) return electronResponse;
      const stripeResponse = await stripe(request, url.pathname);
      if (stripeResponse) return stripeResponse;
      const memoryResponse = await memory(request, url.pathname);
      if (memoryResponse) return memoryResponse;
      const ssoMemoryResponse = await ssoMemory(request, url.pathname);
      if (ssoMemoryResponse) return ssoMemoryResponse;
      const scimMemoryResponse = await scimMemory(request, url.pathname);
      if (scimMemoryResponse) return scimMemoryResponse;
      const scimNoDatabaseResponse = await scimNoDatabase(request, url.pathname);
      if (scimNoDatabaseResponse) return scimNoDatabaseResponse;
      const oauthMemoryResponse = await oauthMemory(request, url.pathname);
      if (oauthMemoryResponse) return oauthMemoryResponse;
      const mcpResponse = await mcpAdmission(request);
      if (mcpResponse) return mcpResponse;
      const ssoDateResponse = await ssoDateControl(request);
      if (ssoDateResponse) return ssoDateResponse;
      if (
        url.pathname === "/__test/server-api/scim" ||
        url.pathname === "/__test/server-api/scim/lifecycle" ||
        url.pathname.startsWith("/__test/profiles/scim/api/auth/")
      ) {
        const scim = await (scimControl ??= scimFixture(authOptions));
        const scimResponse = await scim.handle(request);
        if (scimResponse) return scimResponse;
      }
      const grantResponse = await deviceGrant.handle(request);
      if (grantResponse) return grantResponse;
      const deletionResponse = await deletionHooks.handle(request);
      if (deletionResponse) return deletionResponse;
      const factorTableResponse = await customFactorTable.handle(request);
      if (factorTableResponse) return factorTableResponse;
      if (
        url.pathname === "/__test/api-key-custom-schema/state" ||
        url.pathname.startsWith("/__test/profiles/api-key-custom-schema/api/auth/")
      ) {
        const handle = await (customApiKeySchema ??= apiKeySchemaFixture(authOptions));
        return handle(request);
      }
      const postgresResponse = await postgresSchema.handle(request);
      if (postgresResponse) return postgresResponse;
      const casingResponse = await casing.handle(request);
      if (casingResponse) return casingResponse;
      const microsoftControl = await microsoftFixture.handle(request);
      if (microsoftControl) return microsoftControl;
      if (url.pathname.startsWith("/__test/profiles/error-page/api/auth/")) {
        return errorPageAuth.handler(request);
      }
      if (url.pathname === "/__test/api-error/pages" && request.method === "POST") {
        return errorPageFixture(request, authOptions);
      }
      organizationTransport.observe(request);
      const idStrategyResponse = await idStrategies.handle(request);
      if (idStrategyResponse) return idStrategyResponse;
      const apiErrorResponse = await apiErrors.handle(request);
      if (apiErrorResponse) return apiErrorResponse;
      const rateLimitResponse = await rateLimitFixture.handle(request);
      if (rateLimitResponse) {
        return rateLimitResponse;
      }
      const clientIpResponse = await clientIpFixture.handle(request);
      if (clientIpResponse) {
        return clientIpResponse;
      }
      const anonymousControl = await anonymousProfiles.handle(request);
      if (anonymousControl) {
        return anonymousControl;
      }
      const popupControl = await oauthPopupProfiles.handle(request);
      if (popupControl) return popupControl;
      const proxyControl = await oauthProxyProfiles.handle(request);
      if (proxyControl) {
        return proxyControl;
      }
      const cookieProxyControl = await cookieProxyProfiles.handle(request);
      if (cookieProxyControl) return cookieProxyControl;
      const managedProxyControl = await managedProxyProfiles.handle(request);
      if (managedProxyControl) return managedProxyControl;
      const railwayControl = await railwayFixture.handle(request);
      const redditControl = await redditFixture.handle(request);
      const providerBatchControl = await providerBatch.handle(request);
      if (providerBatchControl) return providerBatchControl;
      if (railwayControl) return railwayControl;
      if (redditControl) return redditControl;
      const polarControl = await polarFixture.handle(request);
      if (polarControl) return polarControl;
      const genericDiscoveryControl = await genericDiscovery.handle(request);
      if (genericDiscoveryControl) return genericDiscoveryControl;
      const genericTokenControl = await genericTokenFixture.handle(request);
      if (genericTokenControl) return genericTokenControl;
      const paypalControl = await paypalFixture.handle(request);
      if (paypalControl) return paypalControl;
      const notionControl = await notionFixture.handle(request);
      const paybinControl = await paybinFixture.handle(request);
      if (notionControl) return notionControl;
      if (paybinControl) return paybinControl;
      const cloudflareControl = await cloudflareFixture.handle(request);
      if (cloudflareControl) {
        return cloudflareControl;
      }
      const facebookControl = await facebookFixture.handle(request);
      if (facebookControl) {
        return facebookControl;
      }
      const dropboxControl = await dropboxFixture.handle(request);
      if (dropboxControl) {
        return dropboxControl;
      }
      const figmaControl = await figmaFixture.handle(request);
      if (figmaControl) {
        return figmaControl;
      }
      const huggingfaceControl = await huggingfaceFixture.handle(request);
      if (huggingfaceControl) {
        return huggingfaceControl;
      }
      const linkedinControl = await linkedinFixture.handle(request);
      if (linkedinControl) return linkedinControl;
      const kakaoControl = await kakaoFixture.handle(request);
      if (kakaoControl) {
        return kakaoControl;
      }
      const lineControl = await lineFixture.handle(request);
      if (lineControl) {
        return lineControl;
      }
      const linearControl = await linearFixture.handle(request);
      if (linearControl) return linearControl;
      const naverControl = await naverFixture.handle(request);
      if (naverControl) return naverControl;
      const kickControl = await kickFixture.handle(request);
      if (kickControl) {
        return kickControl;
      }
      const cognitoControl = await cognitoFixture.handle(request);
      if (cognitoControl) {
        return cognitoControl;
      }
      const additionalControl = await additionalFields.handle(request);
      if (additionalControl) {
        return additionalControl;
      }
      const atlassianControl = await atlassianFixture.handle(request);
      if (atlassianControl) {
        return atlassianControl;
      }
      const appleControl = await appleFixture.handle(request);
      if (appleControl) {
        return appleControl;
      }
      const socialProviderControl = await socialProvidersFixture.handle(request);
      if (socialProviderControl) {
        return socialProviderControl;
      }
      const transportControl = await organizationTransport.handle(request, url);
      if (transportControl) {
        return transportControl;
      }
      if (url.pathname === "/__test/session-field-state") {
        return jsonResponse(sessionFieldsFixture.state(url.searchParams.get("email") ?? ""));
      }
      const cacheControl = await sessionCookieCacheProfiles.handle(request);
      if (cacheControl) {
        return cacheControl;
      }
      const lifecycleControl = await userLifecycleFixture.handle(request);
      if (lifecycleControl) {
        return lifecycleControl;
      }
      for (const [name, profile] of sessionFieldsFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }
      for (const [name, profile] of organizationCreationFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }
      for (const [name, profile] of organizationHooksFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }
      for (const [name, profile] of organizationDeletionFixture.profiles) {
        const base = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === base || url.pathname.startsWith(base + "/")) {
          return profile.handler(request);
        }
      }
      if (
        url.pathname === "/__test/organization-delete-hooks-configure" &&
        request.method === "POST"
      ) {
        return organizationDeletionFixture.configure(
          (await request.json()) as Record<string, unknown>,
        );
      }
      if (
        url.pathname === "/__test/organization-delete-hooks-release" &&
        request.method === "POST"
      ) {
        return organizationDeletionFixture.release();
      }
      if (url.pathname === "/__test/organization-delete-hooks-state" && request.method === "GET") {
        return organizationDeletionFixture.state(url.searchParams.get("waitFor"));
      }
      if (
        url.pathname === "/__test/organization-delete-hooks-server" &&
        request.method === "POST"
      ) {
        return organizationDeletionFixture.server(
          (await request.json()) as Record<string, unknown>,
          request.headers,
        );
      }
      if (url.pathname === "/__test/organization-hooks-configure" && request.method === "POST") {
        return organizationHooksFixture.configure(
          (await request.json()) as Record<string, unknown>,
        );
      }
      for (const [name, profile] of organizationMembershipFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }
      if (
        url.pathname === "/__test/organization-membership-policy/state" &&
        request.method === "GET"
      ) {
        return organizationMembershipFixture.state();
      }
      if (
        url.pathname === "/__test/organization-membership-policy/configure" &&
        request.method === "POST"
      ) {
        return organizationMembershipFixture.configure();
      }
      if (
        url.pathname === "/__test/organization-membership-policy/server" &&
        request.method === "POST"
      ) {
        return organizationMembershipFixture.server(request);
      }
      for (const [name, profile] of organizationInvitationLifecycle.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }
      if (
        url.pathname === "/__test/organization-invitation-life/server" &&
        request.method === "POST"
      ) {
        return organizationInvitationLifecycle.server(request);
      }
      if (
        url.pathname === "/__test/organization-invitation-life/configure" &&
        request.method === "POST"
      ) {
        return organizationInvitationLifecycle.configure(await request.json());
      }
      if (url.pathname === "/__test/organization-invitation-life/state") {
        return organizationInvitationLifecycle.state(url.searchParams.get("wait"));
      }
      if (
        url.pathname === "/__test/organization-invitation-life/release" &&
        request.method === "POST"
      ) {
        return organizationInvitationLifecycle.release();
      }
      for (const [name, profile] of organizationInvitationFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }
      if (
        url.pathname === "/__test/organization-invitation-stage/configure" &&
        request.method === "POST"
      ) {
        return organizationInvitationFixture.configure(await request.json());
      }
      if (
        url.pathname === "/__test/organization-invitation-stage/release" &&
        request.method === "POST"
      ) {
        return organizationInvitationFixture.release();
      }
      if (
        url.pathname === "/__test/organization-invitation-stage/state" &&
        request.method === "GET"
      ) {
        return organizationInvitationFixture.state(url.searchParams.get("waitFor"));
      }
      for (const [name, profile] of organizationAdditionFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }
      if (
        url.pathname === "/__test/organization-member-addition/configure" &&
        request.method === "POST"
      ) {
        return organizationAdditionFixture.configure(
          (await request.json()) as Record<string, unknown>,
        );
      }
      if (
        url.pathname === "/__test/organization-member-addition/release" &&
        request.method === "POST"
      ) {
        return organizationAdditionFixture.release();
      }
      if (
        url.pathname === "/__test/organization-member-addition/state" &&
        request.method === "GET"
      ) {
        return organizationAdditionFixture.state(url.searchParams.get("waitFor"));
      }
      if (
        url.pathname === "/__test/organization-member-addition/server" &&
        request.method === "POST"
      ) {
        return organizationAdditionFixture.server(request);
      }
      if (
        url.pathname === "/__test/organization-member-addition/seed" &&
        request.method === "POST"
      ) {
        return organizationAdditionFixture.seed((await request.json()) as Record<string, unknown>);
      }
      for (const [name, profile] of organizationMemberRemovalFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }
      if (
        url.pathname === "/__test/organization-member-removal-hooks-configure" &&
        request.method === "POST"
      ) {
        return organizationMemberRemovalFixture.configure(
          (await request.json()) as Record<string, unknown>,
        );
      }
      if (
        url.pathname === "/__test/organization-member-removal-hooks-release" &&
        request.method === "POST"
      ) {
        return organizationMemberRemovalFixture.release();
      }
      if (
        url.pathname === "/__test/organization-member-removal-hooks-state" &&
        request.method === "GET"
      ) {
        return organizationMemberRemovalFixture.state(url.searchParams.get("waitFor"));
      }
      if (
        url.pathname === "/__test/organization-member-removal-hooks-server" &&
        request.method === "POST"
      ) {
        return organizationMemberRemovalFixture.server(request);
      }
      if (url.pathname.startsWith("/__test/profiles/org-member-role-hooks/api/auth/")) {
        return organizationMemberRoleFixture.auth.handler(request);
      }
      if (
        url.pathname === "/__test/organization-member-role-hooks-configure" &&
        request.method === "POST"
      ) {
        return organizationMemberRoleFixture.configure(
          (await request.json()) as Record<string, unknown>,
        );
      }
      if (
        url.pathname === "/__test/organization-member-role-hooks-release" &&
        request.method === "POST"
      ) {
        return organizationMemberRoleFixture.release();
      }
      if (
        url.pathname === "/__test/organization-member-role-hooks-state" &&
        request.method === "GET"
      ) {
        return organizationMemberRoleFixture.state(url.searchParams.get("waitFor"));
      }
      for (const [profile, auth] of sessionAdapterFailureFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${profile}/api/auth/`)) {
          return auth.handler(request);
        }
      }
      if (url.pathname === "/__test/session-adapter-failure" && request.method === "POST") {
        return sessionAdapterFailureFixture.control(await request.json());
      }
      if (url.pathname === "/__test/verification-sender-calls") {
        return Response.json({ calls: verificationSenderCalls });
      }
      for (const [name, auth] of twoFactorPendingLookupFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return auth.handler(request);
        }
      }
      if (url.pathname === "/__test/two-factor-pending-lookup" && request.method === "POST") {
        return twoFactorPendingLookupFixture.control(
          (await request.json()) as Record<string, unknown>,
        );
      }
      if (url.pathname.startsWith("/__test/profiles/org-update-hooks/api/auth/")) {
        return organizationUpdateFixture.auth.handler(request);
      }
      if (
        url.pathname === "/__test/organization-update-hooks-configure" &&
        request.method === "POST"
      ) {
        return organizationUpdateFixture.configure(
          (await request.json()) as Record<string, unknown>,
        );
      }
      if (url.pathname === "/__test/organization-update-storage" && request.method === "POST") {
        return organizationUpdateFixture.storage((await request.json()) as Record<string, unknown>);
      }
      if (
        url.pathname === "/__test/organization-update-hooks-release" &&
        request.method === "POST"
      ) {
        return organizationUpdateFixture.release();
      }
      if (url.pathname === "/__test/organization-update-hooks-state" && request.method === "GET") {
        return organizationUpdateFixture.state(url.searchParams.get("waitFor"));
      }
      if (url.pathname === "/__test/organization-hooks-release" && request.method === "POST") {
        return organizationHooksFixture.release();
      }
      if (url.pathname === "/__test/organization-hooks-state" && request.method === "GET") {
        return organizationHooksFixture.state(url.searchParams.get("waitFor"));
      }
      if (url.pathname === "/__test/organization-hooks-create" && request.method === "POST") {
        return organizationHooksFixture.server((await request.json()) as Record<string, unknown>);
      }
      if (url.pathname === "/__test/organization-creation-state" && request.method === "GET") {
        return jsonResponse(
          organizationCreationFixture.state(
            url.searchParams.get("email") ?? "",
            url.searchParams.get("includeMetadata") === "true",
            url.searchParams.get("includeLogo") === "true",
          ),
        );
      }
      if (url.pathname === "/__test/organization-create" && request.method === "POST") {
        return organizationCreationFixture.server(
          (await request.json()) as Record<string, unknown>,
        );
      }
      if (url.pathname === "/__test/organization-metadata-legacy" && request.method === "POST") {
        return organizationCreationFixture.legacyMetadata(
          (await request.json()) as Record<string, unknown>,
        );
      }
      for (const [name, profile] of deviceProfiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.handler(request);
        }
      }

      if (url.pathname === "/__test/device-callback-events") {
        return jsonResponse(deviceCallbackEvents.splice(0));
      }
      if (url.pathname === "/__test/device-state" && request.method === "GET") {
        const deviceCode = url.searchParams.get("deviceCode");
        if (deviceCode === null) {
          return jsonResponse({ message: "deviceCode is required" }, { status: 400 });
        }
        return jsonResponse(
          await authContext.adapter.findOne({
            model: "deviceCode",
            where: [{ field: "deviceCode", value: deviceCode }],
          }),
        );
      }
      if (url.pathname === "/__test/device-generator-state") {
        const grants = await authContext.adapter.findMany({
          model: "deviceCode",
          where: [{ field: "clientId", value: url.searchParams.get("clientId")! }],
        });
        return Response.json({
          events: deviceGeneratorEvents.splice(0),
          grants: grants
            .map((row: any) => ({
              deviceCode: row.deviceCode,
              userCode: row.userCode,
              userId: row.userId ?? null,
              status: row.status,
              clientId: row.clientId,
              scope: row.scope ?? null,
            }))
            .sort((a: any, b: any) => a.deviceCode.localeCompare(b.deviceCode)),
        });
      }
      if (url.pathname === "/__test/email-change-hooks") {
        if (request.method === "POST") {
          const body = await request.json();
          emailChangeHookState.stage = body.stage;
          emailChangeHookState.error = body.error;
          emailChangeHookState.events.length = 0;
        }
        return Response.json({ events: [...emailChangeHookState.events] });
      }
      if (url.pathname === "/__test/device-owner" && request.method === "POST") {
        const body = (await request.json()) as { deviceCode: string; userId: string };
        await authContext.adapter.update({
          model: "deviceCode",
          where: [{ field: "deviceCode", value: body.deviceCode }],
          update: { userId: body.userId },
        });
        return jsonResponse({ changed: true });
      }
      if (url.pathname === "/__test/expire-device" && request.method === "POST") {
        const body: unknown = await readJson(request);
        if (
          !controlRecord(body) ||
          typeof body.deviceCode !== "string" ||
          typeof body.expiresAt !== "string" ||
          !Number.isFinite(Date.parse(body.expiresAt))
        ) {
          return jsonResponse(
            { message: "deviceCode and valid expiresAt are required" },
            { status: 400 },
          );
        }
        await authContext.adapter.updateMany({
          model: "deviceCode",
          where: [{ field: "deviceCode", value: body.deviceCode }],
          update: { expiresAt: new Date(body.expiresAt) },
        });
        return jsonResponse({ status: true });
      }
      if (url.pathname === "/__test/expire-invitation" && request.method === "POST") {
        const body = await readJson(request);
        if (typeof body?.invitationId !== "string" || typeof body?.expiresAt !== "string") {
          return jsonResponse({ message: "Invalid invitation clock" }, { status: 400 });
        }
        const result = database
          .prepare("UPDATE invitation SET expiresAt = ? WHERE id = ?")
          .run(new Date(body.expiresAt).toISOString(), body.invitationId);
        return jsonResponse({ updated: result.changes });
      }

      if (url.pathname === "/__test/secondary-session/control" && request.method === "POST") {
        const body = (await request.json()) as { profile: string; token: string; action: string };
        const cache = secondarySessionCaches.get(body.profile);
        if (!cache) {
          return Response.json({ error: "Unknown profile" }, { status: 400 });
        }
        if (body.action === "remove") {
          cache.delete(body.token);
          return Response.json(null);
        }
        const entry = cache.get(body.token);
        if (entry && entry.expiresAt <= Date.now()) {
          cache.delete(body.token);
        }
        return Response.json({ present: cache.has(body.token) });
      }
      if (
        url.pathname === "/__test/server-api/oauth-provider-clients" &&
        request.method === "POST"
      ) {
        return oauthClients.handle(request);
      }
      if (url.pathname.startsWith("/__test/profiles/oauth-response-fields/api/auth/")) {
        return oauthClients.handle(request);
      }
      if (url.pathname === "/__test/server-api/sso" && request.method === "POST") {
        return ssoControl(request);
      }
      if (url.pathname === "/__test/oauth-provider/resource-metadata" && request.method === "POST") {
        return oauthResourceMetadata(request);
      }
      if (url.pathname === "/__test/server-api/oauth-provider-discovery" && request.method === "POST") {
        return oauthDiscoveryControl(request);
      }
      if (url.pathname === "/__test/server-api/oauth-provider-metadata") {
        return oauthProviderMetadata.endpoint(
          url.searchParams.get("mode") ?? "default",
          url.searchParams.get("operation") ?? "getOAuthServerConfig",
        );
      }
      const metadataMode = request.headers.get("x-test-oauth-discovery-mode");
      if (
        metadataMode &&
        /\/\.well-known\/(oauth-authorization-server|openid-configuration)(\/|$)/.test(url.pathname)
      ) {
        return oauthProviderMetadata.handle(metadataMode, request);
      }
      for (const [name, instance] of openApiInstances) {
        if (url.pathname === `/__test/profiles/${name}/api/auth/__test/server-api/schema`) {
          return instance.api.generateOpenAPISchema({ asResponse: true });
        }
        if (url.pathname === `/__test/profiles/${name}/api/auth/__test/server-api/reference`) {
          return instance.api.openAPIReference({ asResponse: true });
        }
        if (
          name === "openapi-custom-schema" &&
          url.pathname === `/__test/profiles/${name}/api/auth/__test/server-document`
        ) {
          return new Response(JSON.stringify(await instance.api.serverDocument()), {
            headers: { "content-type": "application/json" },
          });
        }
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return instance.handler(request);
        }
      }
      for (const [name, profile] of ottProfiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return profile.auth.handler(request);
        }
      }
      const policyControl = await twoFactorPolicyFixture(request, url);
      if (policyControl) {
        return policyControl;
      }
      const deliveryControl = await twoFactorDeliveryFixture(request, url);
      if (deliveryControl) {
        return deliveryControl;
      }
      const otpControl = await twoFactorOtpFixture(request, url);
      if (otpControl) {
        return otpControl;
      }
      const totpControl = await twoFactorTotpFixture(request, url);
      if (totpControl) {
        return totpControl;
      }
      const ottControl = await oneTimeTokenControl(request, url);
      if (ottControl) {
        return ottControl;
      }

      const teamResponse = await teamFixture(request, url);
      if (teamResponse) {
        return teamResponse;
      }

      const siweResponse = await siweFixture.handle(request);
      if (siweResponse) {
        return siweResponse;
      }

      const dispatchControl = dispatchFixture.handle(request);
      if (dispatchControl) {
        return dispatchControl;
      }
      if (url.pathname === "/__test/lifecycle" && request.method === "GET") {
        const email = url.searchParams.get("email");
        const user = email
          ? await authContext.internalAdapter.findUserByEmail(email, { includeAccounts: true })
          : null;
        const sessions = user?.user
          ? await authContext.adapter.findMany({
              model: "session",
              where: [{ field: "userId", value: user.user.id }],
            })
          : [];
        const state = !email
          ? null
          : !user?.user
            ? { userId: null, accounts: [], sessions: [] }
            : {
                userId: user.user.id,
                accounts: user.accounts.map((row) => ({
                  id: row.id,
                  userId: row.userId,
                  providerId: row.providerId,
                })),
                sessions: sessions.map((row) => ({
                  id: row.id,
                  userId: row.userId,
                  token: row.token,
                })),
              };
        return jsonResponse({ events: lifecycleEvents.splice(0), state });
      }

      if (url.pathname === "/__health") {
        return jsonResponse({
          ok: true,
          oauthBaseURL,
          upstreamVersion: INSTALLED_BETTER_AUTH_VERSION,
        });
      }

      const verificationStorageControl = await verificationStorageFixture.handle(request);
      if (verificationStorageControl) {
        return verificationStorageControl;
      }
      for (const [name, profile] of verificationStorageFixture.profiles) {
        const path = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return verificationStorageFixture.profileHandler(profile, request);
        }
      }
      const userValidationControl = await userValidationFixture.handle(request);
      if (userValidationControl) {
        return userValidationControl;
      }
      for (const [name, profile] of userValidationFixture.profiles) {
        const path = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return profile.handler(request);
        }
      }
      const compromisedPasswordControl = await compromisedPasswordFixture.handle(request);
      if (compromisedPasswordControl) {
        return compromisedPasswordControl;
      }
      for (const [name, profile] of compromisedPasswordFixture.profiles) {
        const path = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return profile.handler(request);
        }
      }
      const signupPolicyControl = await signupPolicyFixture.handle(request);
      if (signupPolicyControl) {
        return signupPolicyControl;
      }
      for (const [name, profile] of signupPolicyFixture.profiles) {
        const path = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return profile.handler(request);
        }
      }
      const captchaControl = await captchaFixture.handle(request);
      if (captchaControl) {
        return captchaControl;
      }
      for (const [path, auth] of captchaFixture.profiles) {
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return auth.handler(request);
        }
      }
      for (const [name, auth] of lastLoginMethodFixture.profiles) {
        const path = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return auth.handler(request);
        }
      }
      for (const [name, auth] of jwtKeyringFixture.profiles) {
        const path = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return auth.handler(request);
        }
      }
      const jwtKeyringControl = await jwtKeyringFixture.handle(request);
      if (jwtKeyringControl) {
        return jwtKeyringControl;
      }
      for (const [name, auth] of remoteJwtFixture.profiles) {
        const path = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return auth.handler(request);
        }
      }
      const remoteJwtControl = await remoteJwtFixture.handle(request);
      if (remoteJwtControl) {
        return remoteJwtControl;
      }
      const lastLoginControl = await lastLoginMethodFixture.handle(request);
      if (lastLoginControl) {
        return lastLoginControl;
      }
      for (const [name, profile] of jwtProfiles) {
        const path = `/__test/profiles/${name}/api/auth`;
        if (url.pathname === path || url.pathname.startsWith(`${path}/`)) {
          return profile.auth.handler(request);
        }
      }
      if (url.pathname === "/__test/jwks-state" && request.method === "GET") {
        const context = await jwtProfiles.get("jwt-default")!.auth.$context;
        const keys = await context.adapter.findMany<{
          id: string;
          publicKey: string;
          privateKey: string;
          createdAt: Date;
          expiresAt: Date | null;
          alg: string | null;
          crv: string | null;
        }>({ model: "jwks", sortBy: { field: "createdAt", direction: "asc" } });
        return jsonResponse(
          keys.map((key) => ({
            id: key.id,
            publicKey: JSON.parse(key.publicKey),
            privateKeyEncrypted: typeof JSON.parse(key.privateKey) === "string",
            createdAt: key.createdAt,
            expiresAt: key.expiresAt,
            alg: key.alg,
            crv: key.crv,
          })),
        );
      }
      if (url.pathname === "/__test/expire-jwk" && request.method === "POST") {
        const body: unknown = await readJson(request);
        if (
          !jwtRecord(body) ||
          typeof body.id !== "string" ||
          typeof body.expiresAt !== "string" ||
          !Number.isFinite(Date.parse(body.expiresAt))
        ) {
          return jsonResponse({ message: "id and valid expiresAt are required" }, { status: 400 });
        }
        const context = await jwtProfiles.get("jwt-default")!.auth.$context;
        await context.adapter.updateMany({
          model: "jwks",
          where: [{ field: "id", value: body.id }],
          update: { expiresAt: new Date(body.expiresAt) },
        });
        return jsonResponse({ status: true });
      }
      if (url.pathname === "/__test/jwt" && request.method === "POST") {
        const body: unknown = await readJson(request);
        if (!jwtRecord(body)) {
          return jsonResponse({ message: "invalid server operation" }, { status: 400 });
        }
        const selected = jwtProfiles.get(
          typeof body.profile === "string"
            ? (body.profile as (typeof JWT_PROFILE_NAMES)[number])
            : "jwt-default",
        )?.auth;
        if (!selected) {
          return jsonResponse({ message: "unknown fixture profile" }, { status: 400 });
        }
        if (body.operation === "sign" && jwtRecord(body.payload)) {
          return jsonResponse(await selected.api.signJWT({ body: { payload: body.payload } }));
        }
        if (body.operation === "verify" && typeof body.token === "string") {
          return jsonResponse(
            await selected.api.verifyJWT({
              body: {
                token: body.token,
                ...(typeof body.issuer === "string" ? { issuer: body.issuer } : {}),
              },
            }),
          );
        }
        if (body.operation === "session-state" && typeof body.token === "string") {
          const context = await selected.$context;
          return jsonResponse(await context.internalAdapter.findSession(body.token));
        }
        return jsonResponse({ message: "invalid server operation" }, { status: 400 });
      }

      if (url.pathname === "/__test/password" && request.method === "POST") {
        const body = (await readJson(request)) as {
          operation?: string;
          password?: string;
          hash?: string;
          email?: string;
        } | null;
        if (body?.operation === "hash" && typeof body.password === "string") {
          return jsonResponse({ hash: await authContext.password.hash(body.password) });
        }
        if (
          body?.operation === "verify" &&
          typeof body.password === "string" &&
          typeof body.hash === "string"
        ) {
          return jsonResponse({
            valid: await authContext.password.verify({ password: body.password, hash: body.hash }),
          });
        }
        if (
          (body?.operation === "import" || body?.operation === "credential") &&
          typeof body.email === "string"
        ) {
          const user = await authContext.internalAdapter.findUserByEmail(body.email, {
            includeAccounts: true,
          });
          const account = user?.accounts.find((entry) => entry.providerId === "credential");
          if (!user?.user || !account) {
            return jsonResponse({ message: "Credential not found" }, { status: 404 });
          }
          if (body.operation === "import") {
            if (typeof body.hash !== "string") {
              return jsonResponse({ message: "hash is required" }, { status: 400 });
            }
            await authContext.internalAdapter.updateAccount(account.id, { password: body.hash });
          }
          const persisted = await authContext.adapter.findOne<typeof account>({
            model: "account",
            where: [{ field: "id", value: account.id }],
          });
          return jsonResponse({
            userId: user.user.id,
            accountId: account.id,
            hash: persisted?.password ?? null,
          });
        }
        return jsonResponse({ message: "Invalid password operation" }, { status: 400 });
      }

      if (url.pathname === "/__test/api-key/create" && request.method === "POST") {
        return jsonResponse(await auth.api.createApiKey({ body: await readJson(request) }));
      }
      if (url.pathname === "/__test/api-key/update" && request.method === "POST") {
        return jsonResponse(await auth.api.updateApiKey({ body: await readJson(request) }));
      }
      const apiKeyStorageControl = await apiKeyStorage.control(request);
      if (apiKeyStorageControl) return apiKeyStorageControl;
      const apiKeyBackgroundControl = await apiKeyBackground.control(request);
      if (apiKeyBackgroundControl) {
        return apiKeyBackgroundControl;
      }
      const apiKeyGenerationControl = await apiKeyGenerationFixture.control(request);
      if (apiKeyGenerationControl) {
        return apiKeyGenerationControl;
      }
      const apiKeyOptionsControl = await apiKeyOptionsFixture.control(request);
      if (apiKeyOptionsControl) {
        return apiKeyOptionsControl;
      }
      const physicalCookieControl = physicalCookies.control(request);
      if (physicalCookieControl) {
        return physicalCookieControl;
      }
      const serverErrorControl = await serverErrorFixture.control(request);
      if (serverErrorControl) return serverErrorControl;
      const frameworkControl = await frameworkFixture.control(request, url);
      if (frameworkControl) return frameworkControl;
      const serverEndpointControl = await serverEndpointFixture.control(request);
      for (const fixture of serverEndpointDynamicFixtures) {
        const response = await fixture.control(request);
        if (response) return response;
      }
      if (serverEndpointControl) {
        return serverEndpointControl;
      }
      const serverEndpointCacheControl = await serverEndpointCacheFixture.control(request);
      if (serverEndpointCacheControl) {
        return serverEndpointCacheControl;
      }
      const serverEndpointVersionControl = await serverEndpointVersionFixture.control(request);
      if (serverEndpointVersionControl) {
        return serverEndpointVersionControl;
      }
      const apiKeyHookControl = await apiKeyHookFixture.control(request);
      if (apiKeyHookControl) {
        return apiKeyHookControl;
      }
      if (url.pathname === "/__test/api-key/verify" && request.method === "POST") {
        return jsonResponse(await auth.api.verifyApiKey({ body: await readJson(request) }));
      }

      if (url.pathname === "/__test/magic-link/hasher-control" && request.method === "POST") {
        magicHasherMode = (await request.json()).mode;
        return Response.json({ status: true });
      }
      if (url.pathname === "/__test/magic-link/generator-control" && request.method === "POST") {
        const body = await request.json();
        if (body.mode) magicGeneratorState.mode = body.mode;
        if (body.clear) magicGeneratorState.receipts.length = 0;
        const counts = database
          .prepare<[], { proofCount: number; userCount: number; sessionCount: number }>(
            "SELECT (SELECT COUNT(*) FROM verification) AS proofCount, (SELECT COUNT(*) FROM user) AS userCount, (SELECT COUNT(*) FROM session) AS sessionCount",
          )
          .get()!;
        return Response.json({ ...magicGeneratorState, ...counts });
      }
      if (url.pathname === "/__test/magic-link" && request.method === "GET") {
        return jsonResponse(magicLinkOutbox.get(url.searchParams.get("email") ?? "") ?? null);
      }
      if (url.pathname === "/__test/phone-notifications") {
        return Response.json(
          phoneFixture.notificationControl(
            request.method === "POST" ? (await request.json()).operation : undefined,
          ),
        );
      }
      if (url.pathname === "/__test/phone-validator-events") {
        return Response.json(phoneFixture.validatorEvents);
      }
      if (url.pathname === "/__test/custom-session-work") {
        return Response.json(
          customSessionFixture.control(
            request.method === "POST" ? await request.json() : undefined,
          ),
        );
      }
      if (url.pathname === "/__test/phone-otp" && request.method === "GET") {
        return jsonResponse(
          phoneFixture.outbox.get(
            `${url.searchParams.get("type") ?? "verification"}:${url.searchParams.get("phoneNumber")}`,
          ) ?? null,
        );
      }
      if (url.pathname === "/__test/phone-callbacks" && request.method === "GET") {
        return jsonResponse(phoneFixture.callbacks);
      }
      const managedSecretsResponse = await managedSecretsFixture.handle(request);
      if (managedSecretsResponse) return managedSecretsResponse;
      if (url.pathname === "/__test/phone-verifier-control" && request.method === "POST") {
        phoneFixture.setVerifierMode((await request.json()).mode);
        return Response.json({ status: true });
      }
      if (url.pathname === "/__test/phone-reset-control" && request.method === "POST") {
        return Response.json(phoneFixture.resetControl((await request.json()).mode));
      }
      if (url.pathname === "/__test/phone-consume-otp" && request.method === "POST") {
        return phoneFixture.consume(await readJson(request));
      }
      if (url.pathname === "/__test/email-otp" && request.method === "GET") {
        return jsonResponse(
          emailOtpOutbox.get(`${url.searchParams.get("type")}:${url.searchParams.get("email")}`) ??
            null,
        );
      }
      if (url.pathname === "/__test/verification-state" && request.method === "GET") {
        const identifier = url.searchParams.get("identifier");
        return jsonResponse(
          await authContext.adapter.findMany({
            model: "verification",
            where: [{ field: "identifier", value: identifier }],
            sortBy: { field: "createdAt", direction: "desc" },
          }),
        );
      }
      if (url.pathname === "/__test/verification-state" && request.method === "POST") {
        const body: unknown = await readJson(request);
        if (!body || typeof body !== "object" || Array.isArray(body)) {
          return jsonResponse({ message: "invalid verification action" }, { status: 400 });
        }
        const record = body as Record<string, unknown>;
        if (typeof record.identifier !== "string" || typeof record.expiresAt !== "string") {
          return jsonResponse({ message: "invalid verification action" }, { status: 400 });
        }
        const expiresAt = new Date(record.expiresAt);
        if (record.action === "seed" && typeof record.value === "string") {
          await authContext.internalAdapter.createVerificationValue({
            identifier: record.identifier,
            value: record.value,
            expiresAt,
          });
        } else if (record.action === "expire") {
          await authContext.adapter.updateMany({
            model: "verification",
            where: [{ field: "identifier", value: record.identifier }],
            update: { expiresAt },
          });
        } else {
          return jsonResponse({ message: "invalid verification action" }, { status: 400 });
        }
        return jsonResponse({ status: true });
      }
      if (url.pathname === "/__test/server-api" && request.method === "POST") {
        const body: unknown = await readJson(request);
        if (!body || typeof body !== "object" || Array.isArray(body)) {
          return jsonResponse({ message: "invalid server operation" }, { status: 400 });
        }
        const record = body as Record<string, unknown>;
        if (
          typeof record.email !== "string" ||
          !["sign-in", "email-verification", "forget-password", "change-email"].includes(
            String(record.type),
          )
        ) {
          return jsonResponse({ message: "invalid server operation" }, { status: 400 });
        }
        const type =
          record.type === "email-verification"
            ? "email-verification"
            : record.type === "forget-password"
              ? "forget-password"
              : record.type === "change-email"
                ? "change-email"
                : "sign-in";
        const selected =
          typeof record.profile === "string" ? otpProfiles.get(record.profile) : auth;
        if (!selected) {
          return jsonResponse({ message: "unknown fixture profile" }, { status: 400 });
        }
        try {
          if (record.operation === "create-email-otp") {
            return jsonResponse(
              await selected.api.createVerificationOTP({ body: { email: record.email, type } }),
            );
          }
          if (record.operation === "get-email-otp") {
            return jsonResponse(
              await selected.api.getVerificationOTP({ query: { email: record.email, type } }),
            );
          }
          if (record.operation === "race-email-otp" && typeof record.otp === "string") {
            const email = record.email;
            const otp = record.otp;
            const results = await Promise.all(
              [0, 1].map(async () => {
                const response = await selected.api.signInEmailOTP({
                  body: { email, otp },
                  asResponse: true,
                });
                return { status: response.status, body: await response.json() };
              }),
            );
            return jsonResponse({
              results: results.sort((left, right) => left.status - right.status),
            });
          }
        } catch (error) {
          if (error instanceof APIError) {
            return jsonResponse(error.body, {
              status:
                typeof error.status === "number"
                  ? error.status
                  : error.status === "BAD_REQUEST"
                    ? 400
                    : 500,
            });
          }
          throw error;
        }
        return jsonResponse({ message: "unknown server operation" }, { status: 400 });
      }
      if (url.pathname === "/__test/residue" && request.method === "GET") {
        return jsonResponse(databaseResidue());
      }
      if (url.pathname === "/__test/reset-state" && request.method === "POST") {
        Object.assign(ottCallbackState, { mode: "success", events: [], serial: 0 });
        stripe.reset();
        // SCIM owns a separate in-memory database from resetDatabaseState.
        if (scimControl) {
          (await scimControl).close();
          scimControl = undefined;
        }
        oauthClients.reset();
        await apiKeyStorage.reset();
        railwayFixture.reset();
        redditFixture.reset();
        providerBatch.reset();
        polarFixture.reset();
        notionFixture.reset();
        paypalFixture.reset();
        genericDiscovery.reset();
        genericTokenFixture.reset();
        paybinFixture.reset();
        cloudflareFixture.reset();
        cognitoFixture.reset();
        dropboxFixture.reset();
        facebookFixture.reset();
        figmaFixture.reset();
        microsoftFixture.reset();
        huggingfaceFixture.reset();
        linkedinFixture.reset();
        kakaoFixture.reset();
        lineFixture.reset();
        linearFixture.reset();
        naverFixture.reset();
        kickFixture.reset();
        atlassianFixture.reset();
        appleFixture.reset();
        socialProvidersFixture.reset();
        await oauthProxyProfiles.reset();
        await cookieProxyProfiles.reset();
        await managedProxyProfiles.reset();
        organizationInvitationFixture.reset();
        organizationInvitationLifecycle.reset();
        anonymousProfiles.reset();
        userValidationFixture.reset();
        additionalFields.reset();
        verificationStorageFixture.reset();
        passkeyRegistration.reset();
        passkeyAuthentication.reset();
        siweFixture.reset();
        multipleSessionFixture.reset();
        customSessionFixture.reset();
        bearerFixture.reset();
        twoFactorPolicyFixture.reset();
        twoFactorOtpFixture.reset();
        await rateLimitFixture.reset();
        await postgresSchema.reset();
        await resetDatabaseState();
        emailOtpOutbox.clear();
        magicLinkOutbox.clear();
        resetPasswordOutbox.clear();
        verificationEmailOutbox.clear();
        changeEmailOutbox.clear();
        twoFactorOtpOutbox.clear();
        phoneFixture.reset();
        resetPasswordMode = "capture";
        oauthRefreshMode = "success";
        socialProfile = defaultSocialProfile();
        socialIdTokenValid = true;
        githubProfile = defaultGitHubProfile();
        githubEmailStatus = 200;
        githubRequests.length = 0;
        return jsonResponse({ status: true });
      }

      if (url.pathname === "/__test/organization-timestamps" && request.method === "POST") {
        const body = (await readJson(request)) as {
          organizationId: string;
          memberId: string;
          createdAt: string;
        };
        const orgWhere = [{ field: "id", value: body.organizationId }];
        const memberWhere = [{ field: "id", value: body.memberId }];
        const org = await authContext.adapter.findOne<Record<string, unknown>>({
          model: "organization",
          where: orgWhere,
        });
        const member = await authContext.adapter.findOne<Record<string, unknown>>({
          model: "member",
          where: memberWhere,
        });
        if (!org || !member || member.organizationId !== org.id) {
          return jsonResponse({ message: "Not found" }, { status: 404 });
        }
        const createdAt = new Date(body.createdAt);
        await authContext.adapter.update({
          model: "organization",
          where: orgWhere,
          update: { createdAt },
        });
        await authContext.adapter.update({
          model: "member",
          where: memberWhere,
          update: { createdAt },
        });
        const persistedOrg = await authContext.adapter.findOne<Record<string, unknown>>({
          model: "organization",
          where: orgWhere,
        });
        const persistedMember = await authContext.adapter.findOne<Record<string, unknown>>({
          model: "member",
          where: memberWhere,
        });
        return jsonResponse({
          organizationId: persistedOrg!.id,
          memberId: persistedMember!.id,
          userId: persistedMember!.userId,
          organizationCreatedAtMillis: new Date(persistedOrg!.createdAt as Date).getTime(),
          memberCreatedAtMillis: new Date(persistedMember!.createdAt as Date).getTime(),
        });
      }

      const authenticationControl = await passkeyAuthentication.handle(request);
      if (authenticationControl) {
        return authenticationControl;
      }
      const enrollmentControl = await passkeyRegistration.handle(request);
      if (enrollmentControl) {
        return enrollmentControl;
      }
      const passkeyControl = await passkeyControls(request);
      if (passkeyControl) {
        return passkeyControl;
      }

      if (url.pathname === "/__test/expire-session" && request.method === "POST") {
        const body = await readJson(request);
        if (typeof body?.token !== "string" || typeof body?.expiresAt !== "string") {
          return jsonResponse({ message: "Invalid session clock" }, { status: 400 });
        }
        const result = database
          .prepare("UPDATE session SET expiresAt = ? WHERE token = ?")
          .run(new Date(body.expiresAt).toISOString(), body.token);
        if (typeof body.createdAt === "string") {
          database
            .prepare("UPDATE session SET createdAt = ? WHERE token = ?")
            .run(new Date(body.createdAt).toISOString(), body.token);
        }
        return jsonResponse({ updated: result.changes });
      }

      const adminBannedMessageResponse = adminBannedMessageFixture.handle(request);
      if (adminBannedMessageResponse) {
        return adminBannedMessageResponse;
      }
      const adminRoleStateResponse = adminPermissionFixture.handle(request);
      if (adminRoleStateResponse) {
        return adminRoleStateResponse;
      }

      if (url.pathname === "/__test/phone-seed-owner" && request.method === "POST") {
        const input = await request.json();
        const selected = phoneFixture.profiles.get(input.profile);
        if (!selected) return Response.json({ message: "invalid profile" }, { status: 400 });
        const context = await selected.$context;
        await context.internalAdapter.updateUser(input.userId, {
          phoneNumber: input.phoneNumber,
          phoneNumberVerified: false,
        });
        return Response.json({ status: true });
      }
      if (url.pathname === "/__test/user-state" && request.method === "GET") {
        const userId = url.searchParams.get("userId");
        if (!userId) {
          return jsonResponse({ message: "userId is required" }, { status: 400 });
        }
        const profileName = url.searchParams.get("profile");
        const selected = profileName ? phoneFixture.profiles.get(profileName) : auth;
        if (!selected) {
          return jsonResponse({ message: "unknown fixture profile" }, { status: 400 });
        }
        const selectedContext = await selected.$context;
        const where = [{ field: "userId", value: userId }];
        const [user, accounts, sessions, twoFactor] = await Promise.all([
          selectedContext.adapter.findOne<Record<string, unknown>>({
            model: "user",
            where: [{ field: "id", value: userId }],
          }),
          selectedContext.adapter.findMany<Record<string, unknown>>({ model: "account", where }),
          selectedContext.adapter.findMany<Record<string, unknown>>({
            model: "session",
            where,
            sortBy: { field: "createdAt", direction: "asc" },
          }),
          selectedContext.adapter.findOne({ model: "twoFactor", where }),
        ]);
        return jsonResponse({
          user: user
            ? {
                id: user.id,
                email: user.email,
                emailVerified: user.emailVerified,
                twoFactorEnabled: user.twoFactorEnabled,
                ...(url.searchParams.get("includeProfile") === "true"
                  ? {
                      name: user.name,
                      image: user.image,
                      createdAt: user.createdAt,
                      updatedAt: user.updatedAt,
                    }
                  : {}),
                ...(profileName
                  ? { phoneNumber: user.phoneNumber, phoneNumberVerified: user.phoneNumberVerified }
                  : {}),
              }
            : null,
          accounts: accounts
            .sort(
              (left, right) =>
                String(left.providerId).localeCompare(String(right.providerId)) ||
                String(left.accountId).localeCompare(String(right.accountId)),
            )
            .map((account) => ({
              id: account.id,
              userId: account.userId,
              accountId: account.accountId,
              providerId: account.providerId,
            })),
          sessions: sessions.map((session) => ({
            id: session.id,
            token: session.token,
            userId: session.userId,
            expiresAt: session.expiresAt,
            activeOrganizationId: session.activeOrganizationId ?? null,
          })),
          twoFactorExists: twoFactor !== null,
        });
      }

      if (url.pathname === "/__test/verification-email" && request.method === "GET") {
        const email = url.searchParams.get("email");
        const record = email ? (verificationEmailOutbox.get(email) ?? null) : null;
        return record
          ? jsonResponse(record)
          : jsonResponse({ message: "Not found" }, { status: 404 });
      }

      if (url.pathname === "/__test/change-email-confirmation" && request.method === "GET") {
        const email = url.searchParams.get("email");
        const record = email ? (changeEmailOutbox.get(email) ?? null) : null;
        return record
          ? jsonResponse(record)
          : jsonResponse({ message: "Not found" }, { status: 404 });
      }

      if (url.pathname === "/__test/reset-password-token" && request.method === "GET") {
        const email = url.searchParams.get("email");
        const record = email ? (resetPasswordOutbox.get(email) ?? null) : null;
        return record
          ? jsonResponse(record)
          : jsonResponse({ message: "Not found" }, { status: 404 });
      }

      if (url.pathname === "/__test/two-factor-otp" && request.method === "GET") {
        const email = url.searchParams.get("email");
        const record = email ? (twoFactorOtpOutbox.get(email) ?? null) : null;
        return record
          ? jsonResponse(record)
          : jsonResponse({ message: "Not found" }, { status: 404 });
      }

      if (url.pathname === "/__test/view-backup-codes" && request.method === "GET") {
        const userId = url.searchParams.get("userId");
        if (!userId) {
          return jsonResponse({ message: "userId is required" }, { status: 400 });
        }

        try {
          const result = await auth.api.viewBackupCodes({
            body: {
              userId,
            },
          });
          return jsonResponse(result);
        } catch (error) {
          const message = error instanceof Error ? error.message : "Unknown error";
          return jsonResponse({ message }, { status: 500 });
        }
      }

      if (url.pathname === "/__test/set-reset-password-mode" && request.method === "POST") {
        const body = (await readJson(request)) as { mode?: string } | null;
        resetPasswordMode = body?.mode === "throw" ? "throw" : "capture";
        return jsonResponse({ status: true, mode: resetPasswordMode });
      }

      if (url.pathname === "/__test/seed-reset-password-token" && request.method === "POST") {
        const body = (await readJson(request)) as {
          email?: string;
          token?: string;
          expiresAt?: string;
        } | null;
        const email = body?.email;
        const token = body?.token;
        const expiresAt = body?.expiresAt;
        const user = email
          ? await authContext.internalAdapter.findUserByEmail(email, {
              includeAccounts: true,
            })
          : null;

        if (!user?.user || !token || !expiresAt) {
          return jsonResponse(
            { message: "email, token, and expiresAt are required" },
            { status: 400 },
          );
        }

        await authContext.internalAdapter.createVerificationValue({
          value: user.user.id,
          identifier: `reset-password:${token}`,
          expiresAt: new Date(expiresAt),
        });

        return jsonResponse({ status: true });
      }

      if (url.pathname === "/__test/seed-delete-user-token" && request.method === "POST") {
        const body = (await readJson(request)) as {
          email?: string;
          token?: string;
          expiresAt?: string;
        } | null;
        const email = body?.email;
        const token = body?.token;
        const expiresAt = body?.expiresAt;
        const user = email
          ? await authContext.internalAdapter.findUserByEmail(email, {
              includeAccounts: true,
            })
          : null;

        if (!user?.user || !token || !expiresAt) {
          return jsonResponse(
            { message: "email, token, and expiresAt are required" },
            { status: 400 },
          );
        }

        await authContext.internalAdapter.createVerificationValue({
          value: user.user.id,
          identifier: `delete-account-${token}`,
          expiresAt: new Date(expiresAt),
        });

        return jsonResponse({ status: true });
      }

      if (url.pathname === "/__test/remove-credential-account" && request.method === "POST") {
        const body = (await readJson(request)) as { email?: string } | null;
        const email = body?.email;
        const user = email
          ? await authContext.internalAdapter.findUserByEmail(email, {
              includeAccounts: true,
            })
          : null;

        if (!user?.user) {
          return jsonResponse({ message: "User not found" }, { status: 404 });
        }

        for (const account of user.accounts ?? []) {
          if (account.providerId === "credential") {
            await authContext.internalAdapter.deleteAccount(account.id);
          }
        }

        return jsonResponse({ status: true });
      }

      if (url.pathname === "/__test/promote-admin" && request.method === "POST") {
        const body = (await readJson(request)) as { email?: string } | null;
        const email = body?.email;
        const user = email
          ? await authContext.internalAdapter.findUserByEmail(email, {
              includeAccounts: true,
            })
          : null;

        if (!user?.user) {
          return jsonResponse({ message: "User not found" }, { status: 404 });
        }

        await authContext.internalAdapter.updateUser(user.user.id, {
          role: "admin",
        });

        return jsonResponse({ status: true });
      }

      if (url.pathname === "/__test/set-oauth-refresh-mode" && request.method === "POST") {
        const body = (await readJson(request)) as { mode?: string } | null;
        oauthRefreshMode = body?.mode === "error" ? "error" : "success";
        return jsonResponse({ status: true, mode: oauthRefreshMode });
      }

      if (url.pathname === "/__test/set-social-profile" && request.method === "POST") {
        const body = (await readJson(request)) as
          | (Partial<SocialProfile> & {
              idTokenValid?: boolean;
            })
          | null;
        socialProfile = {
          ...socialProfile,
          ...(body?.sub ? { sub: body.sub } : {}),
          ...(body?.email ? { email: body.email } : {}),
          ...(body?.name ? { name: body.name } : {}),
          ...(body && hasOwn(body, "image") ? { image: body.image ?? null } : {}),
          ...(typeof body?.emailVerified === "boolean"
            ? { emailVerified: body.emailVerified }
            : {}),
        };
        if (typeof body?.idTokenValid === "boolean") {
          socialIdTokenValid = body.idTokenValid;
        }
        return jsonResponse({
          status: true,
          profile: socialProfile,
          idTokenValid: socialIdTokenValid,
        });
      }

      if (url.pathname === "/__test/github-email-transport") {
        if (request.method === "POST") {
          githubEmailStatus = (await request.json()).status;
          githubRequests.length = 0;
          return jsonResponse({ status: githubEmailStatus });
        }
        return jsonResponse(githubRequests);
      }
      if (url.pathname === "/__test/set-github-profile" && request.method === "POST") {
        const body = (await readJson(request)) as Partial<GitHubProfile> | null;
        githubProfile = {
          ...githubProfile,
          ...(body?.id ? { id: body.id } : {}),
          ...(body?.login ? { login: body.login } : {}),
          ...(body && hasOwn(body, "name") ? { name: body.name ?? null } : {}),
          ...(body && hasOwn(body, "email") ? { email: body.email ?? null } : {}),
          ...(body && hasOwn(body, "avatarUrl") ? { avatarUrl: body.avatarUrl ?? null } : {}),
          ...(Array.isArray(body?.emails) ? { emails: body.emails } : {}),
        };
        return jsonResponse({ status: true, profile: githubProfile });
      }

      if (url.pathname === "/__test/seed-oauth-account" && request.method === "POST") {
        const body = (await readJson(request)) as {
          email?: string;
          providerId?: string;
          accountId?: string;
          accessToken?: string | null;
          refreshToken?: string | null;
          idToken?: string | null;
          accessTokenExpiresAt?: string | null;
          refreshTokenExpiresAt?: string | null;
          scope?: string | null;
          createdAt?: string;
          updatedAt?: string;
        } | null;
        if (
          (body?.createdAt !== undefined || body?.updatedAt !== undefined) &&
          (typeof body.createdAt !== "string" ||
            typeof body.updatedAt !== "string" ||
            !Number.isFinite(Date.parse(body.createdAt)) ||
            !Number.isFinite(Date.parse(body.updatedAt)))
        ) {
          return jsonResponse(
            { message: "Both valid account timestamps required" },
            { status: 400 },
          );
        }
        const email = body?.email;
        const user = email
          ? await authContext.internalAdapter.findUserByEmail(email, {
              includeAccounts: true,
            })
          : null;

        if (!user?.user) {
          return jsonResponse({ message: "User not found" }, { status: 404 });
        }

        const providerId = body?.providerId ?? "mock";
        const accountId = body?.accountId ?? "mock-account-id";
        const existing = user.accounts?.find(
          (account) => account.providerId === providerId && account.accountId === accountId,
        );

        const accountData = {
          accessToken: hasOwn(body, "accessToken")
            ? (body?.accessToken ?? null)
            : "stale-access-token",
          refreshToken: hasOwn(body, "refreshToken")
            ? (body?.refreshToken ?? null)
            : "seed-refresh-token",
          idToken: hasOwn(body, "idToken") ? (body?.idToken ?? null) : "seed-id-token",
          accessTokenExpiresAt: hasOwn(body, "accessTokenExpiresAt")
            ? body?.accessTokenExpiresAt
              ? new Date(body.accessTokenExpiresAt)
              : null
            : new Date(Date.now() - 60_000),
          refreshTokenExpiresAt: hasOwn(body, "refreshTokenExpiresAt")
            ? body?.refreshTokenExpiresAt
              ? new Date(body.refreshTokenExpiresAt)
              : null
            : null,
          scope: hasOwn(body, "scope") ? (body?.scope ?? null) : "openid,email,profile",
        };

        let localAccountId = existing?.id;
        if (existing?.id) {
          await authContext.internalAdapter.updateAccount(existing.id, accountData);
        } else {
          const account = await authContext.internalAdapter.createAccount({
            userId: user.user.id,
            providerId,
            accountId,
            ...accountData,
          });
          localAccountId = account.id;
        }

        if (body?.createdAt !== undefined && body.updatedAt !== undefined) {
          database
            .prepare("UPDATE account SET createdAt=?, updatedAt=? WHERE id=?")
            .run(body.createdAt, body.updatedAt, localAccountId!);
          const timestamps = database
            .prepare("SELECT createdAt,updatedAt FROM account WHERE id=?")
            .get(localAccountId!);
          return jsonResponse({ status: true, accountId: localAccountId, timestamps });
        }
        return jsonResponse({ status: true, accountId: localAccountId });
      }

      for (const [name, instance] of phoneFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return instance.handler(request);
        }
      }
      const setPasswordResponse = await setPasswordFixture.handle(request);
      if (setPasswordResponse) {
        return setPasswordResponse;
      }
      for (const [name, instance] of setPasswordFixture.profiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return instance.handler(request);
        }
      }
      if (url.pathname === "/__test/one-tap/jwks") {
        return googleOneTapJwks();
      }
      if (url.pathname === "/__test/one-tap/state") {
        return oneTapState(oneTapProfiles);
      }
      for (const [name, instance] of googleIdProfiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return instance.handler(request);
        }
      }
      for (const [name, instance] of oneTapProfiles) {
        if (
          url.pathname === `/__test/profiles/${name}/api/auth/__test/server-callback` &&
          request.method === "POST"
        ) {
          const original = request.clone();
          const input = await readJson(request);
          return (instance.api as any).oneTapCallback({
            body: input?.body,
            ...(input?.originalRequest ? { request: original } : {}),
            ...(input?.headers
              ? { headers: new Headers(input.headers as Record<string, string>) }
              : {}),
            asResponse: true,
          });
        }
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return instance.handler(request);
        }
      }
      for (const [name, instance] of magicProfiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return instance.handler(request);
        }
      }
      for (const [name, instance] of otpProfiles) {
        if (url.pathname.startsWith(`/__test/profiles/${name}/api/auth/`)) {
          return instance.handler(request);
        }
      }
      for (const [path, instance] of verificationProfiles) {
        if (url.pathname.startsWith(`${path}/`)) {
          if (path === "/__test/profiles/passkey-acceptance/api/auth") {
            const previous = passkeyTrustFormats.map(
              (identifier) =>
                [identifier, SettingsService.getRootCertificates({ identifier })] as const,
            );
            try {
              for (const identifier of passkeyTrustFormats) {
                SettingsService.setRootCertificates({ identifier, certificates: [passkeyTestCA] });
              }
              return await instance.handler(request);
            } finally {
              for (const [identifier, certificates] of previous) {
                SettingsService.setRootCertificates({ identifier, certificates });
              }
            }
          }
          return instance.handler(request);
        }
      }
      if (
        url.pathname === `${authOptions.basePath ?? "/api/auth"}/jwks` &&
        request.method === "GET"
      ) {
        return oauthClients.handle(request);
      }
      return auth.handler(request);
    } catch (error) {
      console.error("[reference-server] Error:", error);
      return jsonResponse({ message: "Internal server error" }, { status: 500 });
    }
  },
});

console.log(`[reference-server] Listening on http://localhost:${PORT}`);
console.log("READY");

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    server.stop(true);
    oauthServer.stop(true);
    process.exit(0);
  });
}
