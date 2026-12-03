import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "Stripe creates portals, restores cancellation, and reconciles completed checkout",
  async (ctx) => {
    const profile = "stripe-subscriptions";
    const owner = ctx.actor("stripe-lifecycle", profile);
    const request = async (route: string, payload?: unknown) => {
      const response = await owner.fetch(
        `${ctx.baseURL}${authProfilePath(profile)}/subscription/${route}`,
        {
          method: payload === undefined ? "GET" : "POST",
          ...(payload === undefined
            ? {}
            : { headers: { "content-type": "application/json" }, body: JSON.stringify(payload) }),
          redirect: "manual",
        },
      );
      return {
        status: response.status,
        location: response.headers.get("location"),
        data: response.status === 302 ? null : ((await response.json()) as unknown),
      };
    };
    const signup = await owner.client.signUp.email({
      name: "Stripe Lifecycle",
      email: ctx.uniqueEmail("stripe-lifecycle"),
      password: "password123",
    });
    expect(signup.error).toBeNull();
    const portal = await request("billing-portal", {
      returnUrl: "/billing",
      locale: "en",
      disableRedirect: true,
    });
    expect(portal).toMatchObject({
      status: 200,
      data: { url: "https://billing.fixture.test/portal", redirect: false },
    });
    const cancel = await request("cancel", {
      returnUrl: "/billing",
      subscriptionId: "sub_fixture",
    });
    expect(cancel).toMatchObject({
      status: 200,
      data: { url: "https://billing.fixture.test/cancel", redirect: true },
    });
    const denied = await request("billing-portal", {
      returnUrl: "https://untrusted.fixture.test/",
    });
    expect(denied).toMatchObject({ status: 403, data: { code: "INVALID_CALLBACK_URL" } });
    const invalidLocales = [];
    for (const locale of [false, 7, null, ["en"], { language: "en" }]) {
      const invalid = await request("billing-portal", { locale });
      expect(invalid.status).toBe(400);
      invalidLocales.push(invalid);
    }
    const restored = await request("restore", { subscriptionId: "sub_fixture" });
    expect(restored).toMatchObject({
      status: 200,
      data: { id: "sub_fixture", status: "active", cancel_at_period_end: false },
    });
    const repeated = await request("restore", { subscriptionId: "sub_fixture" });
    expect(repeated).toMatchObject({
      status: 400,
      data: { code: "SUBSCRIPTION_NOT_PENDING_CHANGE" },
    });
    const missing = await request("success?callbackURL=%2Fcompleted");
    const failed = await request("success?checkoutSessionId=cs_unknown&callbackURL=%2Fcompleted");
    const unpaid = await request(
      "success?checkoutSessionId=cs_unpaid&callbackURL=%2Fcompleted%3Fx%3D%7BCHECKOUT_SESSION_ID%7D%26y%3D%7BCHECKOUT_SESSION_ID%7D",
    );
    expect(missing).toEqual({ status: 302, location: `${ctx.baseURL}/completed`, data: null });
    expect(failed).toEqual(missing);
    expect(unpaid).toEqual({
      status: 302,
      location: `${ctx.baseURL}/completed?x=cs_unpaid&y=cs_unpaid`,
      data: null,
    });
    const before = await request("list");
    expect(before.data).toMatchObject([{ id: "lifecycle" }]);
    const done = await request(
      "success?checkoutSessionId=cs_fixture&callbackURL=%2Fcompleted%3Fsession%3D%7BCHECKOUT_SESSION_ID%7D",
    );
    expect(done).toMatchObject({
      status: 302,
      location: `${ctx.baseURL}/completed?session=cs_fixture`,
    });

    const subscriptions = await request("list");
    expect(subscriptions).toMatchObject({
      status: 200,
      data: [
        { id: "lifecycle", cancelAtPeriodEnd: false, cancelAt: null, canceledAt: null },
        {
          id: "pending",
          plan: "standard",
          status: "active",
          seats: 2.5,
          stripeSubscriptionId: "sub_checkout",
          periodStart: "1970-01-01T00:00:00.000Z",
          periodEnd: "2026-01-01T00:00:00.000Z",
          trialStart: "2025-01-01T00:00:00.000Z",
          trialEnd: "2025-02-01T00:00:00.000Z",
          endedAt: "2023-01-01T00:00:00.000Z",
          priceId: "price_yearly",
        },
      ],
    });
    return {
      portal,
      cancel,
      denied,
      invalidLocales,
      restored,
      repeated,
      missing,
      failed,
      unpaid,
      before,
      done,
      subscriptions,
    };
  },
);
