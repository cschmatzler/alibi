#!/usr/bin/env nub

import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";

const parseArgs = (argv) => {
  const result = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];

    if (!token.startsWith("--")) {
      throw new Error(`Unknown argument: ${token}`);
    }

    const key = token.slice(2);
    const value = argv[i + 1];

    if (!value || value.startsWith("--")) {
      throw new Error(`Missing value for --${key}`);
    }

    result[key] = value;
    i += 1;
  }
  return result;
};

const args = parseArgs(process.argv.slice(2));
const profile = args.profile;
const outputPath = args.output ? resolve(args.output) : null;

if (!profile) {
  throw new Error("Missing --profile");
}

if (!outputPath) {
  throw new Error("Missing --output");
}

const { betterAuth } = await import("better-auth/minimal");
const barrel = await import("better-auth/plugins");

// apiKey left the `better-auth/plugins` barrel in better-auth 1.5.0.
const plugins = { ...barrel };

if (typeof plugins.apiKey !== "function") {
  const { apiKey } = await import("@better-auth/api-key");
  plugins.apiKey = apiKey;
}

const { passkey } = await import("@better-auth/passkey");

const requiredPlugin = (name, ...factoryArgs) => {
  const factory = plugins[name];
  if (typeof factory !== "function") {
    throw new Error(`Plugin '${name}' is not exported by better-auth/plugins`);
  }
  return factory(...factoryArgs);
};

const noopAsync = async () => {};

const profiles = {
  core: () => [requiredPlugin("openAPI")],
  "aligned-rs": () => [
    requiredPlugin("openAPI"),
    requiredPlugin("admin"),
    requiredPlugin("apiKey", { enableSessionForAPIKeys: true }),
    requiredPlugin("twoFactor"),
    requiredPlugin("organization"),
    requiredPlugin("username"),
    requiredPlugin("oneTimeToken"),
    requiredPlugin("jwt"),
    passkey(),
  ],
  "all-in": () => [
    requiredPlugin("openAPI"),
    requiredPlugin("admin"),
    requiredPlugin("anonymous"),
    requiredPlugin("apiKey", { enableSessionForAPIKeys: true }),
    requiredPlugin("bearer"),
    requiredPlugin("captcha", {
      provider: "cloudflare-turnstile",
      secretKey: "dummy-captcha-secret",
    }),
    requiredPlugin("customSession", async ({ user, session }) => ({ user, session })),
    requiredPlugin("deviceAuthorization"),
    requiredPlugin("emailOTP", { sendVerificationOTP: noopAsync }),
    requiredPlugin("genericOAuth", {
      config: [
        {
          providerId: "dummy-oauth",
          clientId: "dummy-client-id",
          clientSecret: "dummy-client-secret",
          authorizationUrl: "https://example.com/oauth/authorize",
          tokenUrl: "https://example.com/oauth/token",
          userInfoUrl: "https://example.com/oauth/userinfo",
          scopes: ["openid", "profile", "email"],
        },
      ],
    }),
    requiredPlugin("haveIBeenPwned"),
    requiredPlugin("jwt"),
    requiredPlugin("lastLoginMethod"),
    requiredPlugin("magicLink", { sendMagicLink: noopAsync }),
    requiredPlugin("multiSession"),
    requiredPlugin("oAuthProxy"),
    requiredPlugin("oneTap", { clientId: "dummy-client-id" }),
    requiredPlugin("oneTimeToken"),
    requiredPlugin("organization", {
      teams: { enabled: true },
      dynamicAccessControl: { enabled: true },
    }),
    requiredPlugin("phoneNumber"),
    requiredPlugin("siwe", {
      domain: "localhost",
      getNonce: async () => "dummy-nonce",
      verifyMessage: async () => true,
    }),
    requiredPlugin("testUtils"),
    requiredPlugin("twoFactor"),
    requiredPlugin("username"),
    passkey(),
  ],
};

const buildPlugins = profiles[profile];

if (profile !== "companions" && typeof buildPlugins !== "function") {
  throw new Error(
    `Unsupported profile '${profile}'. Allowed: ${Object.keys(profiles).join(", ")}, companions`,
  );
}

const makeAuth = (selectPlugins) =>
  betterAuth({
    secret: "better-auth-rs-openapi-alignment-script-secret-32-bytes",
    baseURL: "http://localhost:3000",
    trustedOrigins: ["http://localhost:3000"],
    emailAndPassword: {
      enabled: true,
    },
    socialProviders: {},
    plugins: selectPlugins(),
  });

function runtimeRoutes(instances) {
  return [
    ...new Set(
      instances.flatMap((instance) =>
        Object.values(instance.api).flatMap((endpoint) => {
          if (!endpoint.path || endpoint.options?.metadata?.SERVER_ONLY) return [];
          return [endpoint.options?.method ?? "GET"]
            .flat()
            .map((method) => `${method} ${endpoint.path.replace(/:[^/]+|\{[^}]+\}/g, "{}")}`);
        }),
      ),
    ),
  ].sort();
}

if (profile === "companions") {
  if (args.format !== "routes") throw new Error("Profile companions requires --format routes");
  const [{ oauthProvider }, { sso }, { scim }, { expo }, { electron }, { stripe }] =
    await Promise.all([
      import("@better-auth/oauth-provider"),
      import("@better-auth/sso"),
      import("@better-auth/scim"),
      import("@better-auth/expo"),
      import("@better-auth/electron"),
      import("@better-auth/stripe"),
    ]);
  const jwtPlugin = requiredPlugin("jwt");
  const baseline = makeAuth(() => [jwtPlugin]);
  await baseline.$context;
  const core = new Set(runtimeRoutes([baseline]));
  const companions = {
    electron: [electron()],
    expo: [expo()],
    "oauth-popup": [requiredPlugin("oauthPopup")],
    "oauth-provider": [jwtPlugin, oauthProvider({ loginPage: "/login", consentPage: "/consent" })],
    sso: [sso({ domainVerification: { enabled: true }, saml: { enableSingleLogout: true } })],
    scim: [
      scim({
        connections: [],
        managedConnections: {
          credentialHashSecret: "route-inventory-secret-at-least-32-characters",
        },
      }),
    ],
    stripe: [
      stripe({
        stripeClient: {},
        stripeWebhookSecret: "route-inventory-fixture",
        subscription: { enabled: true, plans: [] },
      }),
    ],
  };
  const routes = {};
  for (const [name, selected] of Object.entries(companions)) {
    const auth = makeAuth(() => selected);
    await auth.$context;
    routes[name] = runtimeRoutes([auth]).filter((route) => !core.has(route));
  }
  await writeFile(outputPath, JSON.stringify(routes, null, 2), "utf8");
  console.log(`[ok] ${profile} -> ${outputPath}`);
  process.exit(0);
}

const auth = makeAuth(buildPlugins);

if (!auth.api || typeof auth.api.generateOpenAPISchema !== "function") {
  throw new Error("generateOpenAPISchema is not available. Ensure openAPI() is enabled.");
}

const schema =
  args.format === "routes"
    ? // Plugins can replace endpoint metadata (for example customSession narrows
      // get-session to GET). Union profiles so overrides cannot hide core methods.
      runtimeRoutes([
        auth,
        ...(profile === "all-in"
          ? [makeAuth(profiles.core), makeAuth(profiles["aligned-rs"])]
          : []),
      ])
    : await auth.api.generateOpenAPISchema();

await writeFile(outputPath, JSON.stringify(schema, null, 2), "utf8");
console.log(`[ok] ${profile} -> ${outputPath}`);
