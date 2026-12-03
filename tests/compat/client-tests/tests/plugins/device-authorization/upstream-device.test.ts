import { APIError } from "@better-auth/core/error";
import { parseSetCookieHeader } from "better-auth/cookies";
import { expect } from "vitest";
import { z } from "zod";

import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const path = "packages/better-auth/src/plugins/device-authorization/device-authorization.test.ts";
const digest = "1f32ae2faff4721f14d5f029c246f841a67f97b740c82031d32ad19c32b90e4f";
const fixtureCases = [
  ["device code request", ["should support custom client ID and scope"]],
  [
    "device token polling",
    [
      "should return authorization_pending when not approved",
      "should return error for invalid device code",
    ],
  ],
  [
    "device verification",
    [
      "accepts lowercase user codes for verification, approval, and denial",
      "ignores readability punctuation and whitespace for default user codes",
      "only returns authorization context to the authenticated owner",
      "should handle invalid user code",
    ],
  ],
  [
    "device approval flow",
    [
      "sends no-store on the device code response",
      "sends no-store on the device token response",
      "should approve device and create session",
      "should deny device authorization",
      "should require authentication for approval",
      "should enforce rate limiting with slow_down error",
    ],
  ],
  [
    "edge cases",
    [
      "should not allow approving already processed device code",
      "should handle user code without dashes",
      "should store and use scope from device code request",
      "should require authentication for deny",
      "should allow first user to approve but prevent re-approval",
    ],
  ],
] as const;

const suites = await Promise.all(
  fixtureCases.map(async ([suite, titles]) => ({
    suite,
    cases: await selectedPinnedTests(path, digest, ["device authorization flow", suite], titles),
  })),
);

const issuedCode = z.object({ device_code: z.string(), user_code: z.string() });

async function setup(ctx: ScenarioContext) {
  const actor = ctx.actor("pinned-device");
  const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
  expect((await actor.client.signUp.email(testUser)).error).toBeNull();
  const signInWithTestUser = async () => {
    const headers = new Headers();
    const signedIn = await actor.client.signIn.email({
      email: testUser.email,
      password: testUser.password,
      fetchOptions: {
        onSuccess({ response }) {
          const cookie = parseSetCookieHeader(response.headers.get("set-cookie") ?? "").get(
            "better-auth.session_token",
          );
          expect(cookie).toBeDefined();
          headers.set("cookie", `better-auth.session_token=${cookie!.value}`);
        },
      },
    });
    expect(signedIn.error).toBeNull();
    return { headers, user: signedIn.data!.user };
  };

  const issued = new Map<string, string>();
  type Args = { body?: unknown; query?: unknown; headers?: Headers; asResponse?: boolean };
  const call =
    (operation: "code" | "verify" | "token" | "approve" | "deny") =>
    async ({ headers, asResponse, ...input }: Args) => {
      const response = await actor.fetch(`${ctx.baseURL}/__test/server-api/device-${operation}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          ...input,
          ...(headers && { headers: Object.fromEntries(headers) }),
        }),
      });
      if (asResponse) return response;
      const body: unknown = await response.json();
      if (!response.ok) {
        throw new APIError(
          response.status as ConstructorParameters<typeof APIError>[0],
          z.record(z.string(), z.unknown()).parse(body),
          response.headers,
          response.status,
        );
      }
      if (operation === "code") {
        const { device_code, user_code } = issuedCode.parse(body);
        issued.set(user_code, device_code);
      }
      return body;
    };
  const auth = {
    api: {
      deviceCode: call("code"),
      deviceVerify: call("verify"),
      deviceToken: call("token"),
      deviceApprove: call("approve"),
      deviceDeny: call("deny"),
    },
  };
  const db = {
    async findOne(input: { model: string; where: { field: string; value: string }[] }) {
      expect(input.model).toBe("deviceCode");
      expect(input.where.map(({ field }) => field)).toEqual(["userCode"]);
      const deviceCode = issued.get(input.where[0]!.value);
      if (!deviceCode) throw new Error("Unobserved device code in pinned database lookup");
      return ctx.readDeviceState({ deviceCode });
    },
  };
  return { auth, db, signInWithTestUser, expect };
}

for (const { suite, cases } of suites) {
  compatScenario(`pinned ${suite} assertions use direct device endpoints`, async (ctx) => {
    await replayPinnedTests(cases, await setup(ctx));
  });
}
