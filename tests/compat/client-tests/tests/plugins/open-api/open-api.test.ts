import { expect } from "vitest";
import { z } from "zod";

import {
  assertExactJsonModelPayload,
  assertExactJsonResponses,
  exactJsonResponseOptions,
  openApiReferenceScript,
} from "../../../support/assurance/exact-json";
import { fixtureAuthResponseFetch } from "../../../support/fixture-auth-response";
import type { FixtureProfile } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

const documentSchema = z
  .object({
    openapi: z.literal("3.1.1"),
    info: z.object({
      title: z.literal("Better Auth"),
      description: z.literal("API Reference for your Better Auth Instance"),
      version: z.literal("1.1.0"),
    }),
    components: z.object({
      schemas: z.record(z.string(), z.unknown()),
      securitySchemes: z.record(z.string(), z.unknown()),
    }),
    security: z.array(z.unknown()),
    servers: z.array(z.object({ url: z.string() })),
    tags: z.array(z.unknown()),
    paths: z.record(z.string(), z.record(z.string(), z.unknown())),
  })
  .passthrough();

type FixtureFetch = (input: string) => Promise<Response>;

async function assertPublishedSchema(
  fetch: FixtureFetch,
  baseURL: string,
  reference: "server-api" | "html",
) {
  const raw = await fetch(`${baseURL}/api/auth/open-api/generate-schema`);
  expect(raw.status).toBe(200);
  const control = await fetch(
    `${baseURL}/api/auth${reference === "html" ? "/reference" : "/__test/server-api/schema"}`,
  );
  expect(control.status).toBe(200);
  return assertExactJsonResponses(raw, control, reference === "html" ? "openapi-html" : "json");
}

for (const profile of [
  "openapi-minimal",
  "openapi-last-login",
  "openapi-last-login-database",
  "openapi-default",
  "openapi-configured",
  "openapi-jwt",
  "openapi-username",
  "openapi-custom-schema",
  "openapi-plugins",
  "openapi-plugins-teams",
  "openapi-plugins-configured",
  "openapi-plugins-stripe-webhook",
  "openapi-plugins-stripe",
  "openapi-plugins-stripe-organization",
] as const) {
  compatScenario(
    `OpenAPI ${profile} generates the complete configured document and reference frame`,
    async (ctx) => {
      const actor = ctx.actor("docs", profile);
      const response = await actor.fetch(`${ctx.baseURL}/api/auth/__test/server-api/schema`);
      expect(response.status).toBe(200);
      expect(response.headers.get("set-cookie")).toBeNull();
      const schema = documentSchema.parse(await response.clone().json());

      if (!profile.startsWith("openapi-plugins") && profile !== "openapi-custom-schema") {
        expect(Object.keys(schema.paths).sort()).toEqual(
          [
            ...(profile === "openapi-username"
              ? ["/sign-in/username", "/is-username-available"]
              : []),
            ...(profile === "openapi-configured" ? [] : ["/error"]),
            "/sign-in/social",
            "/sign-up/email",
            "/sign-in/email",
            "/link-social",
            "/account-info",
            "/callback/{id}",
            "/change-email",
            "/change-password",
            "/delete-user",
            "/delete-user/callback",
            "/get-access-token",
            "/get-session",
            "/list-accounts",
            "/list-sessions",
            "/ok",
            "/refresh-token",
            "/request-password-reset",
            "/reset-password",
            "/reset-password/{token}",
            "/revoke-other-sessions",
            "/revoke-session",
            "/revoke-sessions",
            "/send-verification-email",
            "/sign-out",
            "/unlink-account",
            "/update-user",
            "/update-session",
            "/verify-email",
            "/verify-password",
          ].sort(),
        );
      }

      expect(schema.servers).toEqual([
        { url: `${ctx.baseURL}/__test/profiles/${profile}/api/auth` },
      ]);
      expect(schema.paths).toHaveProperty(["/get-session", "get", "operationId"], "getSession");
      expect(schema.paths).toHaveProperty(
        ["/get-session", "post", "operationId"],
        "getSessionPost",
      );
      expect(schema.paths).toHaveProperty(
        ["/update-session", "post", "operationId"],
        "updateSession",
      );
      expect(schema.paths).not.toHaveProperty("/reference");
      expect(schema.paths).not.toHaveProperty("/open-api/generate-schema");

      if (!profile.startsWith("openapi-plugins")) {
        expect(Object.keys(schema.components.schemas).sort()).toEqual(
          profile === "openapi-jwt"
            ? ["Account", "Jwks", "Session", "User", "Verification"]
            : profile === "openapi-custom-schema"
              ? ["Account", "Document", "Session", "User", "Verification"]
              : ["Account", "Session", "User", "Verification"],
        );
      }

      expect(schema.components.schemas.User).toHaveProperty("properties.emailVerified", {
        type: "boolean",
        default: false,
        readOnly: true,
      });

      if (profile.startsWith("openapi-plugins")) {
        expect(schema.paths).toHaveProperty("/admin/remove-user");
        expect(schema.paths).toHaveProperty("/organization/create");
        expect(schema.paths).toHaveProperty("/passkey/verify-registration");
        expect(schema.paths).toHaveProperty("/two-factor/enable");
        expect(schema.paths).toHaveProperty("/multi-session/list-device-sessions");
        expect(schema.paths).toHaveProperty("/phone-number/verify");
        expect(schema.paths).toHaveProperty("/siwe/nonce");
        if (profile.startsWith("openapi-plugins-stripe")) {
          expect(schema.paths).toHaveProperty(
            ["/stripe/webhook", "post", "operationId"],
            "handleStripeWebhook",
          );
          expect(schema.components.schemas.User).toHaveProperty("properties.stripeCustomerId", {
            type: "string",
            readOnly: true,
          });
          if (profile === "openapi-plugins-stripe-webhook") {
            expect(schema.paths).not.toHaveProperty("/subscription/upgrade");
            expect(schema.components.schemas).not.toHaveProperty("Subscription");
          } else {
            expect(schema.paths["/subscription/upgrade"]).toHaveProperty("post.requestBody");
            expect(schema.paths["/subscription/success"]).toHaveProperty(
              "get.parameters.length",
              2,
            );
            expect(schema.components.schemas).toHaveProperty(
              ["Subscription", "required"],
              ["id", "plan", "referenceId"],
            );
          }
          if (profile === "openapi-plugins-stripe-organization") {
            expect(schema.components.schemas.Organization).toHaveProperty(
              "properties.stripeCustomerId",
              { type: "string", readOnly: true },
            );
          } else {
            expect(schema.components.schemas.Organization).not.toHaveProperty(
              "properties.stripeCustomerId",
            );
          }
        }
        expect(schema.paths["/electron/token"]).toHaveProperty("post.operationId", "electronToken");
        expect(schema.paths["/electron/init-oauth-proxy"]).toHaveProperty(
          "get.parameters.length",
          3,
        );
        expect(schema.paths["/electron/transfer-user"]).toHaveProperty(
          "post.requestBody.required",
          true,
        );
        expect(schema.paths["/expo-authorization-proxy"]).toHaveProperty(
          "get.parameters.length",
          2,
        );
        expect(schema.components.schemas).toHaveProperty("WalletAddress");
        expect(schema.components.schemas.User).toHaveProperty("properties.phoneNumberVerified", {
          type: "boolean",
          readOnly: true,
        });
        expect(schema.components.schemas).toHaveProperty("Apikey");
        expect(schema.components.schemas.Apikey).toHaveProperty(
          "properties.rateLimitMax.default",
          profile === "openapi-plugins-configured" ? 43 : 10,
        );
        expect(schema.components.schemas.Apikey).toHaveProperty(
          "properties.rateLimitTimeWindow.default",
          profile === "openapi-plugins-configured" ? 7654321 : 86400000,
        );
        expect(schema.components.schemas).toHaveProperty("Passkey");
        expect(schema.components.schemas.User).toHaveProperty("properties.banned", {
          type: "boolean",
          default: false,
          readOnly: true,
        });

        if (profile === "openapi-plugins-teams") {
          expect(schema.paths).toHaveProperty("/organization/create-team");
          expect(schema.components.schemas).toHaveProperty("Team");
          expect(schema.components.schemas).toHaveProperty("OrganizationRole");
          expect(schema.components.schemas.Session).toHaveProperty("properties.activeTeamId");
        } else {
          expect(schema.components.schemas).not.toHaveProperty("Team");
          expect(schema.components.schemas).not.toHaveProperty("OrganizationRole");
          expect(schema.components.schemas.Session).not.toHaveProperty("properties.activeTeamId");
        }
      } else {
        expect(schema.components.schemas.User).not.toHaveProperty("properties.banned");
      }

      if (profile.startsWith("openapi-last-login")) {
        const user = z
          .object({ properties: z.record(z.string(), z.unknown()) })
          .parse(schema.components.schemas.User);
        expect(user.properties.lastLoginMethod).toEqual(
          profile === "openapi-last-login-database"
            ? { type: "string", readOnly: true }
            : undefined,
        );
      }

      if (profile === "openapi-custom-schema") {
        expect(schema.components.schemas.User).toHaveProperty("properties.access", {
          type: ["reader", "editor"],
          default: "reader",
        });
        expect(schema.paths["/sign-up/email"]).toHaveProperty(
          "post.requestBody.content.application/json.schema.properties.access",
          { type: "string", enum: ["reader", "editor"] },
        );
        expect(schema.paths["/update-user"]).toHaveProperty(
          "post.requestBody.content.application/json.schema.properties.aliases",
          { type: "array", items: { type: "string" } },
        );
        expect(schema.paths["/sign-up/email"]).toHaveProperty(
          "post.requestBody.content.application/json.schema.properties.anniversary",
          { type: "string", format: "date-time" },
        );
        expect(schema.components.schemas.User).toHaveProperty("properties.metadata", {
          type: "json",
          default: null,
          readOnly: true,
        });

        const model = z
          .object({ required: z.array(z.string()) })
          .passthrough()
          .parse(schema.components.schemas.User);
        expect(model.required).not.toContain("metadata");
        expect(schema.paths["/sign-up/email"]).not.toHaveProperty(
          "post.requestBody.content.application/json.schema.properties.metadata",
        );
        expect(schema.paths["/update-user"]).not.toHaveProperty(
          "post.requestBody.content.application/json.schema.properties.metadata",
        );
      }

      if (profile === "openapi-default") {
        const ids = new Set<string>();
        for (const path of Object.values(schema.paths)) {
          for (const method of ["get", "post", "put", "patch", "delete"]) {
            const id = (path[method] as { operationId?: string } | undefined)?.operationId;
            if (!id) continue;
            expect(ids.has(id)).toBe(false);
            ids.add(id);
          }
        }
        for (const model of ["User", "Session"]) {
          expect(schema.components.schemas[model]).toHaveProperty("properties.id", {
            type: "string",
            readOnly: true,
          });
          expect(schema.components.schemas[model]).toHaveProperty(
            "required",
            expect.arrayContaining(["id"]),
          );
          expect(schema.components.schemas[model]).not.toHaveProperty(
            "properties.createdAt.default",
          );
        }
        expect(schema.components.schemas.User).toHaveProperty(
          "required",
          expect.arrayContaining(["emailVerified"]),
        );
        expect(schema.components.schemas.User).not.toHaveProperty("properties.updatedAt.default");
        for (const method of ["get", "post"]) {
          expect(schema.paths["/callback/{id}"]).toHaveProperty(
            [method, "parameters"],
            expect.arrayContaining([
              { name: "id", in: "path", required: true, schema: { type: "string" } },
            ]),
          );
        }
      }

      if (profile === "openapi-username") {
        expect(schema.components.schemas.User).toHaveProperty("properties.username", {
          type: "string",
        });
        for (const path of ["/sign-up/email", "/update-user"]) {
          for (const field of ["username", "displayUsername"]) {
            expect(schema.paths[path]).toHaveProperty(
              ["post", "requestBody", "content", "application/json", "schema", "properties", field],
              { type: "string" },
            );
          }
        }
        const signup = schema.paths["/sign-up/email"];
        const required = [
          "post",
          "requestBody",
          "content",
          "application/json",
          "schema",
          "required",
        ];
        expect(signup).toHaveProperty(
          required,
          expect.arrayContaining(["name", "email", "password"]),
        );
        expect(signup).not.toHaveProperty(required, expect.arrayContaining(["username"]));
        expect(signup).not.toHaveProperty(required, expect.arrayContaining(["displayUsername"]));
      }

      expect(schema.components.schemas.Session).not.toHaveProperty("properties.active");

      const raw = await actor.fetch(`${ctx.baseURL}/api/auth/open-api/generate-schema`);
      expect(raw.status).toBe(200);
      expect(raw.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      const publicSchema = await assertExactJsonResponses(raw, response);
      expect(publicSchema).toEqual(schema);

      const path = profile === "openapi-configured" ? "/docs" : "/reference";
      const html = await actor.fetch(`${ctx.baseURL}/api/auth/__test/server-api/reference`);
      expect(html.status).toBe(200);
      expect(html.headers.get("content-type")?.split(";")[0]).toBe("text/html");

      const page = await html.text();
      const routed = await actor.fetch(`${ctx.baseURL}/api/auth${path}`);
      expect(routed.status).toBe(200);
      expect(await routed.text()).toBe(page);
      expect(html.headers.get("set-cookie")).toBeNull();
      const embedded = openApiReferenceScript(page);
      expect(JSON.parse(embedded)).toEqual(schema);
      expect(page.match(/nonce="fixture-reference-nonce"/g)?.length ?? 0).toBe(
        profile === "openapi-configured" ? 2 : 0,
      );
      expect(page).toContain(`theme: "${profile === "openapi-configured" ? "moon" : "default"}"`);

      // Compare the entire HTML frame verbatim, with the complete embedded document
      // compared structurally above and in the returned observation.
      const frame = page.replace(embedded, "<document>");
      const wrongPath = await actor.fetch(
        `${ctx.baseURL}/api/auth${profile === "openapi-configured" ? "/reference" : "/docs"}`,
      );
      expect(wrongPath.status).toBe(404);

      const custom = [];

      if (profile === "openapi-custom-schema") {
        expect(schema.paths["/documents/{id}"]).toHaveProperty("post.operationId", "documentPost");
        expect(schema.paths).toHaveProperty("/documentation-hidden");
        expect(schema.paths).not.toHaveProperty("/documentation-server-only");
        expect(schema.paths).not.toHaveProperty("/documentation-disabled");
        expect(schema.components.schemas.Document).toHaveProperty("required", ["id", "label"]);
        expect(schema.components.schemas.Document).toHaveProperty("properties.secret", {
          type: "string",
          readOnly: true,
        });
        expect(schema.components.schemas.Document).toHaveProperty("properties.dynamic", {
          type: "number",
        });

        const approvedLabels = ["approved"];
        for (const [path, method, body, expected] of [
          ["/__test/server-document", "GET", undefined, { kind: "server-only" }],
          ["/documents/fixture-id", "GET", undefined, { id: "fixture-id" }],
          [
            "/documents/fixture-id",
            "POST",
            approvedLabels,
            { id: "fixture-id", labels: approvedLabels },
          ],
          ["/documents/fixture-id", "POST", null, { id: "fixture-id", labels: null }],
          ["/documentation-hidden", "GET", undefined, { kind: "hidden" }],
          ["/documentation-server-only", "GET", undefined, ""],
          ["/documentation-disabled", "GET", undefined, "Not Found"],
        ] as const) {
          const response = await actor.fetch(`${ctx.baseURL}/api/auth${path}`, {
            method,
            ...(body !== undefined
              ? { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }
              : {}),
          });
          const text = await response.text();
          if (typeof expected === "string") {
            expect(text).toBe(expected);
          } else {
            assertExactJsonModelPayload(response, JSON.parse(text), expected);
          }
          custom.push({ path, status: response.status, body: text });
        }

        expect(custom.map((result) => result.status)).toEqual([200, 200, 200, 200, 200, 404, 404]);
      }

      const minimal = [];

      if (profile === "openapi-minimal") {
        const unauthorized = { code: "UNAUTHORIZED", message: "Unauthorized" };
        for (const [path, method, body, expected] of [
          ["/get-session", "GET", undefined, null],
          [
            "/sign-up/email",
            "POST",
            {
              name: "Disabled User",
              email: "disabled-openapi@example.test",
              password: "disabled-openapi-password",
            },
            {
              code: "EMAIL_PASSWORD_SIGN_UP_DISABLED",
              message: "Email and password sign up is not enabled",
            },
          ],
          [
            "/sign-in/email",
            "POST",
            { email: "disabled-openapi@example.test", password: "disabled-openapi-password" },
            { code: "EMAIL_PASSWORD_DISABLED", message: "Email and password is not enabled" },
          ],
          ["/list-sessions", "GET", undefined, unauthorized],
          ["/change-email", "POST", { newEmail: "changed-openapi@example.test" }, unauthorized],
          ["/delete-user", "POST", {}, unauthorized],
        ] as const) {
          const response = await actor.fetch(`${ctx.baseURL}/api/auth${path}`, {
            method,
            headers: body ? { "content-type": "application/json" } : {},
            ...(body ? { body: JSON.stringify(body) } : {}),
          });
          const actual = await response.json();
          assertExactJsonModelPayload(response, actual, expected);
          minimal.push({ path, status: response.status, body: actual });
        }

        expect(minimal[0]).toEqual({ path: "/get-session", status: 200, body: null });
        expect(minimal[1]?.status).toBe(400);
        expect(minimal[2]?.status).toBe(400);
        expect(minimal[3]?.status).toBe(401);

        const fixtureFetch = fixtureAuthResponseFetch(ctx, actor.fetch, {
          shape: "core",
          sessions: true,
        });
        const signup = await fixtureFetch(
          `${ctx.baseURL}/__test/profiles/openapi-default/api/auth/sign-up/email`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              name: "Configured User",
              email: ctx.uniqueEmail("openapi-minimal"),
              password: "configured-openapi-password",
            }),
          },
        );
        expect(signup.status).toBe(200);

        const created = z
          .object({ user: z.object({ id: z.string(), email: z.string() }) })
          .passthrough()
          .parse(await signup.json());

        for (const [path, method, body, status, expected] of [
          [
            "/change-email",
            "POST",
            { newEmail: "changed-openapi@example.test" },
            400,
            { code: "CHANGE_EMAIL_DISABLED", message: "Change email is disabled" },
          ],
          ["/delete-user", "POST", {}, 404, undefined],
          [
            "/delete-user/callback?token=unused",
            "GET",
            undefined,
            404,
            { code: "NOT_FOUND", message: "Not found" },
          ],
        ] as const) {
          const response = await actor.fetch(`${ctx.baseURL}/api/auth${path}`, {
            method,
            ...(body
              ? { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }
              : {}),
          });
          expect(response.status).toBe(status);

          const text = await response.text();
          const actual = text ? JSON.parse(text) : "";
          if (expected !== undefined) {
            assertExactJsonModelPayload(response, actual, expected);
          } else {
            expect(text).toBe("");
          }
          minimal.push({ path, status: response.status, body: actual });
        }

        const session = await fixtureFetch(`${ctx.baseURL}/api/auth/get-session`);
        const retained = z
          .object({ user: z.object({ id: z.string(), email: z.string() }) })
          .passthrough()
          .parse(await session.json());
        expect(retained.user).toEqual(created.user);

        minimal.push({ path: "retained-session", status: session.status, body: retained });
      }

      return ctx.snapshot({ schema, frame, wrongPath: wrongPath.status, minimal, custom });
    },
    [],
    30_000,
    {
      oracle: {
        unroutedRequests: "asserts the unconfigured reference path and disabled routes 404",
      },
    },
  );
}

compatScenario(
  "OpenAPI documents email OTP request bodies and sign-in extensions",
  async (ctx) => {
    const actor = ctx.actor("docs", "openapi-email-otp");
    const document = documentSchema.parse(
      await assertPublishedSchema(actor.fetch, ctx.baseURL, "html"),
    );
    for (const path of [
      "/email-otp/send-verification-otp",
      "/email-otp/check-verification-otp",
      "/email-otp/verify-email",
      "/sign-in/email-otp",
      "/email-otp/request-password-reset",
      "/forget-password/email-otp",
      "/email-otp/reset-password",
      "/email-otp/request-email-change",
      "/email-otp/change-email",
    ]) {
      expect(document.paths[path]?.post).toHaveProperty("requestBody");
    }
    const signIn = document.paths["/sign-in/email-otp"]?.post;
    expect(signIn).toMatchObject({
      requestBody: {
        required: true,
        content: {
          "application/json": {
            schema: {
              type: "object",
              required: ["email", "otp"],
              properties: {
                email: { type: "string" },
                otp: { type: "string" },
                name: { type: "string" },
                image: { type: "string" },
              },
            },
          },
        },
      },
    });
    const propertiesPath = [
      "requestBody",
      "content",
      "application/json",
      "schema",
      "additionalProperties",
    ];
    expect(signIn).toHaveProperty(propertiesPath, {});

    const reset = document.paths["/email-otp/reset-password"]?.post;
    expect(reset).toMatchObject({
      requestBody: {
        required: true,
        content: {
          "application/json": {
            schema: { type: "object", required: ["email", "otp", "password"] },
          },
        },
      },
    });
    expect(reset).not.toHaveProperty(propertiesPath);
    return ctx.snapshot(document);
  },
  ["GET /open-api/generate-schema"],
);

compatScenario(
  "OpenAPI disabling the reference preserves the public schema endpoint",
  async (ctx) => {
    const profile: FixtureProfile = "openapi-disabled";
    const actor = ctx.actor("docs", profile);
    const schema = await actor.client.$fetch("/open-api/generate-schema", { method: "GET" });
    expect(schema.error).toBeNull();

    const document = documentSchema.parse(schema.data);
    expect(await assertPublishedSchema(actor.fetch, ctx.baseURL, "server-api")).toEqual(document);
    const page = await actor.fetch(`${ctx.baseURL}/api/auth/__test/server-api/reference`);
    expect(page.status).toBe(404);
    expect(await page.text()).toBe("");

    return ctx.snapshot({ document, status: page.status });
  },
  [],
  30_000,
  { oracle: { unroutedRequests: "asserts the disabled reference page 404s" } },
);

for (const profile of ["session-fields", "session-fields-plugins"] as const) {
  compatScenario(
    `OpenAPI ${profile} documents real custom session columns with source-specific config precedence`,
    async (ctx) => {
      const actor = ctx.actor("docs", profile);
      const response = await actor.client.$fetch("/open-api/generate-schema", { method: "GET" });
      expect(response.error).toBeNull();

      const schema = documentSchema.parse(response.data);
      const model = z
        .object({ properties: z.record(z.string(), z.unknown()), required: z.array(z.string()) })
        .parse(schema.components.schemas.Session);
      expect(model.properties.label).toEqual({ type: "string", default: "initial" });
      expect(model.properties.hidden).toEqual({ type: "string", default: "server-secret" });
      expect(model.properties.serverOnly).toEqual({
        type: "string",
        default: "locked",
        readOnly: true,
      });
      expect(model.properties.callback).toEqual({ type: "string" });
      expect(model.properties.payload).toEqual({ type: "json", default: { initial: true } });
      expect(model.required).not.toContain("hidden");
      expect(model.properties.activeOrganizationId).toEqual({
        type: "string",
        default:
          profile === "session-fields-plugins"
            ? "configured-default-org"
            : "declared-without-plugin",
      });
      // The configured required/returned flags override plugin table metadata here,
      // while the plugin's distinct output policy returns this field in session SDK tests.
      expect(model.required).not.toContain("activeOrganizationId");
      expect(schema.paths).toHaveProperty(
        ["/update-session", "post", "operationId"],
        "updateSession",
      );
      expect(schema.paths).not.toHaveProperty("/open-api/generate-schema");

      expect(await assertPublishedSchema(actor.fetch, ctx.baseURL, "html")).toEqual(schema);

      return ctx.snapshot({ schema });
    },
  );
}

for (const mode of ["explicit", "empty"] as const) {
  compatScenario(
    `OpenAPI explicit parameter metadata ${mode} replaces inference and deduplicates paths`,
    async (ctx) => {
      const actor = ctx.actor("parameter-docs", "openapi-parameters");
      const expected = { id: "document-42", inferred: "real-input", documented: "visible" };
      const live = await actor.client.$fetch(`/parameters-${mode}/document-42`, {
        method: "GET",
        query: { inferred: "real-input", documented: "visible" },
        ...exactJsonResponseOptions(200, expected),
      });
      expect(live.error).toBeNull();
      expect(live.data).toEqual(expected);
      const generated = await actor.client.$fetch("/open-api/generate-schema", { method: "GET" });
      expect(generated.error).toBeNull();
      const schema = documentSchema.parse(generated.data);
      expect(await assertPublishedSchema(actor.fetch, ctx.baseURL, "html")).toEqual(schema);
      const route = `/parameters-${mode}/{id}`;
      expect(schema.paths).toHaveProperty([route, "get", "parameters"]);
      const operation: any = schema.paths[route]!.get;
      expect(operation.operationId).toBe(`parameters${mode}`);
      expect(operation.parameters).toEqual(
        mode === "empty"
          ? [{ name: "id", in: "path", required: true, schema: { type: "string" } }]
          : [
              {
                name: "documented",
                in: "query",
                required: true,
                description: "Explicit query",
                schema: { type: "string", enum: ["visible"] },
              },
              {
                name: "id",
                in: "path",
                required: true,
                description: "Application identifier",
                schema: { type: "string", pattern: "^document-[0-9]+$" },
              },
            ],
      );
      expect(
        operation.parameters.filter((p: any) => p.in === "path" && p.name === "id"),
      ).toHaveLength(1);
      expect(operation.parameters.some((p: any) => p.name === "inferred")).toBe(false);
      return { live: ctx.snapshot(live), generated: ctx.snapshot(generated) };
    },
    ["GET /open-api/generate-schema"],
  );
}

compatScenario(
  "OpenAPI repeated operation IDs skip occupied method suffixes and remain stable",
  async (ctx) => {
    const actor = ctx.actor("collision-docs", "openapi-collisions");
    const expected = {
      reserved: "collisionGet",
      first: "collision",
      second: "collisionGet2",
      third: "collisionGet3",
    };
    const live = [];
    for (const route of Object.keys(expected)) {
      const result = await actor.client.$fetch(`/collisions/${route}`, {
        method: "GET",
        ...exactJsonResponseOptions(200, { route }),
      });
      expect(result.error).toBeNull();
      expect(result.data).toEqual({ route });
      live.push(ctx.snapshot(result));
    }
    const generated = await actor.client.$fetch("/open-api/generate-schema", { method: "GET" });
    expect(generated.error).toBeNull();
    const schema = documentSchema.parse(generated.data);
    expect(await assertPublishedSchema(actor.fetch, ctx.baseURL, "html")).toEqual(schema);
    for (const [route, operationId] of Object.entries(expected)) {
      expect(schema.paths).toHaveProperty(
        [`/collisions/${route}`, "get", "operationId"],
        operationId,
      );
    }
    const identifiers = Object.keys(expected).map(
      (route) => (schema.paths[`/collisions/${route}`]!.get as any).operationId,
    );
    expect(new Set(identifiers).size).toBe(identifiers.length);
    const repeated = await actor.client.$fetch("/open-api/generate-schema", { method: "GET" });
    expect(repeated).toEqual(generated);
    return { live, generated: ctx.snapshot(generated), repeated: ctx.snapshot(repeated) };
  },
  ["GET /open-api/generate-schema"],
);
