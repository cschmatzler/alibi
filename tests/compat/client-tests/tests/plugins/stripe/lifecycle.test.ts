import { expect } from "vitest";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";
import { exactStripeSignup } from "./signup-response";

compatScenario(
  "Stripe creates portals, restores cancellation, and reconciles completed checkout",
  async (ctx) => {
    const profile = "stripe-subscriptions";
    const owner = ctx.actor("stripe-lifecycle", profile);
    const request = async (
      route: string,
      payload?: unknown,
      model?: Parameters<typeof assertExactJsonModelPayload>[2],
    ) => {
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
      const data: unknown = response.status === 302 ? null : await response.json();
      if (model !== undefined) assertExactJsonModelPayload(response, data, model);
      return { status: response.status, location: response.headers.get("location"), data };
    };
    const email = ctx.uniqueEmail("stripe-lifecycle");
    const signup = await owner.client.signUp.email({
      name: "Stripe Lifecycle",
      email,
      password: "password123",
      fetchOptions: exactStripeSignup(ctx.baseURL, email),
    });
    expect(signup.error).toBeNull();
    expect(signup.data).not.toBeNull();
    const referenceId = signup.data!.user.id;
    const portal = await request(
      "billing-portal",
      {
        returnUrl: "/billing",
        locale: "en",
        disableRedirect: true,
      },
      { url: "https://billing.fixture.test/portal", redirect: false },
    );
    expect(portal).toMatchObject({
      status: 200,
      data: { url: "https://billing.fixture.test/portal", redirect: false },
    });
    const cancel = await request(
      "cancel",
      {
        returnUrl: "/billing",
        subscriptionId: "sub_fixture",
      },
      { url: "https://billing.fixture.test/cancel", redirect: true },
    );
    expect(cancel).toMatchObject({
      status: 200,
      data: { url: "https://billing.fixture.test/cancel", redirect: true },
    });
    const denied = await request(
      "billing-portal",
      { returnUrl: "https://untrusted.fixture.test/" },
      { code: "INVALID_CALLBACK_URL", message: "Invalid callbackURL" },
    );
    expect(denied).toMatchObject({ status: 403, data: { code: "INVALID_CALLBACK_URL" } });
    const invalidLocales = [];
    for (const locale of [false, 7, null, ["en"], { language: "en" }]) {
      const invalid = await request("billing-portal", { locale });
      expect(invalid.status).toBe(400);
      invalidLocales.push(invalid);
    }
    const restored = await request(
      "restore",
      { subscriptionId: "sub_fixture" },
      {
        id: "sub_fixture",
        status: "active",
        cancel_at_period_end: false,
      },
    );
    expect(restored).toMatchObject({
      status: 200,
      data: { id: "sub_fixture", status: "active", cancel_at_period_end: false },
    });
    const repeated = await request(
      "restore",
      { subscriptionId: "sub_fixture" },
      {
        code: "SUBSCRIPTION_NOT_PENDING_CHANGE",
        message: "Subscription has no pending cancellation or scheduled plan change",
      },
    );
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
    const lifecycle = {
      id: "lifecycle",
      referenceId,
      plan: "Standard",
      status: "active",
      billingInterval: "month",
      stripeCustomerId: "cus_fixture",
      stripeSubscriptionId: "sub_fixture",
      cancelAtPeriodEnd: false,
      cancelAt: null,
      canceledAt: null,
      limits: { seats: 3 },
      priceId: "price_monthly",
    };
    const before = await request("list", undefined, [lifecycle]);
    expect(before.status).toBe(200);
    const done = await request(
      "success?checkoutSessionId=cs_fixture&callbackURL=%2Fcompleted%3Fsession%3D%7BCHECKOUT_SESSION_ID%7D",
    );
    expect(done).toMatchObject({
      status: 302,
      location: `${ctx.baseURL}/completed?session=cs_fixture`,
    });

    const subscriptions = await request("list", undefined, [
      lifecycle,
      {
        id: "pending",
        referenceId,
        plan: "standard",
        status: "active",
        seats: 2.5,
        stripeSubscriptionId: "sub_checkout",
        billingInterval: "year",
        periodStart: "1970-01-01T00:00:00.000Z",
        periodEnd: "2026-01-01T00:00:00.000Z",
        trialStart: "2025-01-01T00:00:00.000Z",
        trialEnd: "2025-02-01T00:00:00.000Z",
        endedAt: "2023-01-01T00:00:00.000Z",
        cancelAtPeriodEnd: false,
        cancelAt: null,
        canceledAt: null,
        limits: { seats: 3 },
        priceId: "price_yearly",
      },
    ]);
    expect(subscriptions.status).toBe(200);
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
