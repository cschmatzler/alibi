import { expect } from "vitest";

import { compatScenario } from "../support/scenario";

const environment = process.env.COMPAT_ASSURANCE_FIXTURE_ENVIRONMENT;
const testDefaults = ["test", "test-flag", "trusted-origins"].some((mode) => mode === environment);

compatScenario(
  `origin defaults follow the host environment (${environment ?? "production"})`,
  async (ctx) => {
    const callbackURL = "https://outside.invalid/signed-in";
    const browserForm = { "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate" };
    const cases = [
      {
        profile: "dispatch-default",
        callbackURL,
        allowed: testDefaults,
        code: "INVALID_CALLBACK_URL",
      },
      {
        profile: "dispatch-default",
        headers: browserForm,
        allowed: testDefaults,
        code: "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED",
      },
      {
        profile: "dispatch-origin-required",
        callbackURL,
        allowed: false,
        code: "INVALID_CALLBACK_URL",
      },
      {
        profile: "dispatch-origin-path",
        callbackURL,
        allowed: false,
        code: "INVALID_CALLBACK_URL",
      },
      {
        profile: "dispatch-origin-off-explicit-csrf",
        headers: browserForm,
        allowed: false,
        code: "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED",
      },
    ] as const;
    const observations = [];

    for (const [index, settings] of cases.entries()) {
      const actor = ctx.actor(`origin-${index}`, settings.profile);
      const email = ctx.uniqueEmail(`origin-${index}`);
      const result = await actor.client.signUp.email(
        {
          email,
          name: "Origin Actor",
          password: "Password123!",
          ...("callbackURL" in settings ? { callbackURL: settings.callbackURL } : {}),
        },
        "headers" in settings ? { headers: settings.headers } : undefined,
      );
      if (settings.allowed) {
        expect(result.error).toBeNull();
        expect(result.data?.user.email).toBe(email);
      } else {
        expect(result.error).toMatchObject({ status: 403, code: settings.code });
      }
      observations.push(ctx.snapshot(result));
    }
    return observations;
  },
);
