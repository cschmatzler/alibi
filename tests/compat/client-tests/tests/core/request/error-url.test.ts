import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";
compatScenario(
  "configured error URL preserves existing query and fragment and takes precedence over HTML customization",
  async (ctx) => {
    const observations = [];
    for (const profile of ["error-url-redirect", "error-url-html"] as const) {
      for (const description of [undefined, "detail + & café"]) {
        const query = new URLSearchParams({ error: "BAD_CODE" });
        if (description !== undefined) query.set("error_description", description);
        const response = await ctx.rawRequest({
          path: authProfilePath(profile) + "/error?" + query,
          redirect: "manual",
        });
        expect(response).toEqual({
          status: 302,
          location:
            "/problem?keep=a%2Bb&error=BAD_CODE" +
            (description === undefined ? "" : "&error_description=detail+%2B+%26+caf%C3%A9") +
            "#error-panel",
          body: null,
        });
        observations.push({ profile, response });
      }
    }
    return { observations };
  },
  ["GET /error"],
);

compatScenario(
  "OAuth callback failure keeps its relative destination and form-encodes new parameters",
  async (ctx) => {
    const profile = "generic-token-none";
    const actor = ctx.actor("owner", profile);
    const start = await actor.client.signIn.social({
      provider: "generic",
      callbackURL: "/dashboard",
      errorCallbackURL: "/oauth+problem?keep=hello%20world&literal=~&#retry",
    });
    expect(start.error).toBeNull();
    const state = new URL(start.data!.url!).searchParams.get("state")!;
    expect(state).toBeTruthy();
    const params = new URLSearchParams({
      state,
      error: "access denied",
      error_description: "detail + & café",
    });
    const callback = await actor.fetch(
      ctx.baseURL + authProfilePath(profile) + "/callback/generic?" + params,
      { redirect: "manual" },
    );
    expect(callback.status).toBe(302);
    expect(callback.headers.get("location")).toBe(
      "/oauth+problem?keep=hello%20world&literal=~&error=access+denied" +
        "&error_description=detail+%2B+%26+caf%C3%A9#retry",
    );
    expect((await actor.client.getSession()).data).toBeNull();
  },
  ["POST /sign-in/social", "GET /callback/{}", "GET /get-session"],
);

compatScenario(
  "email verification failure appends its error before an empty fragment",
  async (ctx) => {
    const params = new URLSearchParams({
      token: "invalid-token",
      callbackURL: "/verify+problem?keep=hello%20world&literal=~&#",
    });
    await expect(
      ctx.rawRequest({ path: "/api/auth/verify-email?" + params, redirect: "manual" }),
    ).resolves.toEqual({
      status: 302,
      location: "/verify+problem?keep=hello%20world&literal=~&error=INVALID_TOKEN#",
      body: null,
    });
  },
  ["GET /verify-email"],
);
