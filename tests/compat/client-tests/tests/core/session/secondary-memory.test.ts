import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "implicit memory uses server-side secondary session authority and configured cookie defaults",
  async (ctx) => {
    const results = [];
    for (const mode of ["only", "combined", "preserved", "cookie-off"] as const) {
      const profile = `session-secondary-memory-${mode}` as const;
      const actor = ctx.actor(mode, profile);
      const email = ctx.uniqueEmail(mode);
      const base = `${ctx.baseURL}${authProfilePath(profile)}`;
      const issued = await actor.fetch(`${base}/sign-up/email`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email,
          name: "Secondary session",
          password: "framework-session-password",
        }),
      });
      expect(issued.status).toBe(200);
      expect(issued.headers.getSetCookie().map((entry) => entry.split("=", 1)[0])).toEqual([
        "better-auth.session_token",
      ]);
      const { token, user } = (await issued.json()) as { token: string; user: unknown };
      expect(user).not.toHaveProperty("image");
      const cache = async (action: "inspect" | "remove", key = token) => {
        const response = await ctx.rawRequest({
          path: "/__test/secondary-session/control",
          method: "POST",
          json: { token: key, profile, action },
        });
        expect(response.status).toBe(200);
        return response.body;
      };
      expect(await cache("inspect")).toEqual({ present: true });
      const cached = await actor.client.getSession();
      expect(cached.data?.session.token).toBe(token);
      expect(cached.data?.user).not.toHaveProperty("image");
      expect(await cache("remove")).toBeNull();
      expect(await cache("inspect")).toEqual({ present: false });
      const after = await actor.client.getSession();
      expect(after.error).toBeNull();
      expect(Boolean(after.data)).toBe(mode === "combined");
      if (after.data) expect(after.data.session.token).toBe(token);

      const signOut = await actor.fetch(`${base}/sign-out`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      expect(signOut.status).toBe(200);
      const names = signOut.headers.getSetCookie().map((entry) => entry.split("=", 1)[0]);
      expect(names.includes("better-auth.account_data")).toBe(mode !== "cookie-off");
      expect(names).not.toContain("better-auth.oauth_state");
      expect((await actor.client.getSession()).data).toBeNull();
      results.push({ mode, fellBack: Boolean(after.data), signOutCookies: names });
      if (mode === "only") {
        expect(
          (await actor.client.requestPasswordReset({ email, redirectTo: "/" })).error,
        ).toBeNull();
        const delivery = await ctx.rawRequest({
          path: `/__test/reset-password-token?email=${encodeURIComponent(email)}`,
        });
        expect(delivery.status).toBe(200);
        const { token } = delivery.body as { token: string };
        expect(typeof token).toBe("string");
        const verification = `verification:reset-password:${token}`;
        expect(await cache("inspect", verification)).toEqual({ present: true });
        const newPassword = "secondary-fixture-new-password";
        const accepted = await actor.client.resetPassword({ token, newPassword });
        expect(accepted.error).toBeNull();
        expect(accepted.data).toMatchObject({ status: true });
        expect(await cache("inspect", verification)).toEqual({ present: false });
        expect(
          (await actor.client.signIn.email({ email, password: newPassword })).error,
        ).toBeNull();
      }
    }
    return results;
  },
  [
    "POST /sign-up/email",
    "GET /get-session",
    "POST /sign-out",
    "POST /request-password-reset",
    "POST /reset-password",
    "POST /sign-in/email",
  ],
);
