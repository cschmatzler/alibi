import { createAuthClient } from "better-auth/client";
import { emailOTPClient } from "better-auth/client/plugins";
import { expect, vi } from "vitest";
import { z } from "zod";

import { pinnedServerApi } from "../../../support/assurance/upstream-server-api";
import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { authProfilePath, type FixtureProfile } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";
import { readOtp } from "./helpers";

const path = "packages/better-auth/src/plugins/email-otp/email-otp.test.ts";
const digest = "1fe681a20460b8d6b75e6f10b8a4e38e468424db20e93dfc52d0a41f31cd2ce7";
const standard = await selectedPinnedTests(path, digest, "email-otp", [
  "should verify email with otp",
  "should sign-in with otp",
  "should sign-up with otp",
  "should sign-up with otp and set name and image",
  "should sign-up with uppercase email",
  "should sign-up with varying case email",
  "should reset password using new emailOtp.requestPasswordReset endpoint",
  "should reset password using deprecated forgetPassword endpoint (backward compatibility)",
  "should fail on invalid email",
  "should reject change-email type",
]);
const verification = await selectedPinnedTests(path, digest, "email-otp-verify", [
  "should prevent user enumeration when disableSignUp is enabled",
  "should block after exceeding allowed attempts",
  "should block reset password after exceeding allowed attempts",
]);
const consumption = await selectedPinnedTests(path, digest, "race condition protection", [
  "should delete OTP after successful sign-in",
  "should delete OTP after successful email verification",
  "should delete OTP after successful password reset",
  "should increment attempts on a wrong code without burning a valid OTP, and reject replay of a consumed code",
  "should lock out after the attempt budget is exhausted and not recreate the OTP",
]);
const directCases = await selectedPinnedTests(path, digest, "email-otp", [
  "should create verification otp on server",
]);

const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
const otp = "123456";
const capturedDelivery = z.object({
  email: z.string().email(),
  type: z.enum(["email-verification", "sign-in", "forget-password", "change-email"]),
});

async function setup(ctx: ScenarioContext, profile: FixtureProfile, observeDelivery = false) {
  const actor = ctx.actor("pinned-email-otp", profile);
  const otpFn = vi.fn<(email: string, value: string, kind: string) => void>();
  const client = createAuthClient({
    baseURL: ctx.baseURL + authProfilePath(profile),
    plugins: [emailOTPClient()],
    fetchOptions: {
      async customFetchImpl(input, init) {
        const response = await actor.fetch(input, { ...init, credentials: "omit" });
        if (observeDelivery && response.ok) {
          const outbound = new Request(input, init);
          if (new URL(outbound.url).pathname.endsWith("/email-otp/send-verification-otp")) {
            const { type, email } = capturedDelivery.parse(await outbound.json());
            const delivered = await readOtp(ctx, email.toLowerCase(), type);
            expect(delivered).toBe(otp);
            otpFn(email.toLowerCase(), delivered, type);
          }
        }
        return response;
      },
    },
  });
  expect((await client.signUp.email(testUser)).error).toBeNull();
  return { client, testUser, otp, otpFn, expect };
}

compatScenario("pinned email OTP lifecycle assertions use the published client", async (ctx) => {
  await replayPinnedTests(standard, await setup(ctx, "otp-pinned", true));
});

compatScenario("pinned email OTP checks cover enumeration and attempt limits", async (ctx) => {
  await replayPinnedTests(verification, await setup(ctx, "passwordless-disabled"));
});

compatScenario(
  "pinned email OTP assertions verify persisted consumption and attempts",
  async (ctx) => {
    const bindings = await setup(ctx, "otp-pinned-consumption", true);
    const authCtx = {
      internalAdapter: {
        async findVerificationValue(identifier: string) {
          const rows = z
            .array(z.object({ value: z.string() }))
            .parse(await ctx.readVerificationState({ identifier }));
          return rows[0] ?? null;
        },
      },
    };
    function splitAtLastColon(value: string) {
      const index = value.lastIndexOf(":");
      expect(index).toBeGreaterThanOrEqual(0);
      return [value.slice(0, index), value.slice(index + 1)];
    }
    await replayPinnedTests(consumption, { ...bindings, authCtx, splitAtLastColon });
  },
);

compatScenario("pinned email OTP creation uses the server endpoint", async (ctx) => {
  const direct = pinnedServerApi(ctx);
  const auth = {
    api: {
      createVerificationOTP: (args: Parameters<typeof direct>[1]) =>
        direct("createVerificationOTP", args),
    },
  };
  await replayPinnedTests(directCases, { auth, expect, otp: "" });
});
