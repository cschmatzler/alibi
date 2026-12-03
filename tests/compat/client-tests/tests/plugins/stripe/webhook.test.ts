import { createHmac } from "node:crypto";

import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

const secret = "whsec_compat_fixture";
const event = '{\n  "type": "customer.subscription.updated", "data": { "object": {} }\n}';

function signature(body: string, timestamp: number) {
  const digest = createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
  return `t=${timestamp},v1=${digest}`;
}

compatScenario("Stripe authenticates the original webhook body before dispatch", async (ctx) => {
  const fixture = ctx.actor("stripe-webhook").fetch;
  const send = async (body?: string, signed?: string, path = authProfilePath("stripe")) => {
    const response = await fixture(`${ctx.baseURL}${path}/stripe/webhook`, {
      method: "POST",
      body,
      headers: {
        "content-type": "application/json",
        ...(signed ? { "stripe-signature": signed } : {}),
      },
    });
    const output: unknown = await response.json();
    return { status: response.status, output };
  };
  const now = Math.floor(Date.now() / 1000);
  const accepted = await send(event, signature(event, now));
  expect(accepted).toEqual({ status: 200, output: { success: true } });
  const rotated = await send(event, `${signature(event, now)},v1=invalid`);
  expect(rotated).toEqual(accepted);

  const rejectedEvent = '{"type":"fixture.reject"}';
  const thinEvent = '{"object":"v2.core.event","type":"fixture.event"}';
  const malformed = '{"type":';
  const cases = [
    [await send(), 400, "STRIPE_SIGNATURE_NOT_FOUND"],
    [await send("", signature("", now)), 400, "FAILED_TO_CONSTRUCT_STRIPE_EVENT"],
    [await send(event), 400, "STRIPE_SIGNATURE_NOT_FOUND"],
    [
      await send(event, signature(event, now), authProfilePath("stripe-no-secret")),
      500,
      "STRIPE_WEBHOOK_SECRET_NOT_FOUND",
    ],
    [
      await send(event.trim().replaceAll("\n", ""), signature(event, now)),
      400,
      "FAILED_TO_CONSTRUCT_STRIPE_EVENT",
    ],
    [await send(event, signature(event, now - 330)), 400, "FAILED_TO_CONSTRUCT_STRIPE_EVENT"],
    [await send(thinEvent, signature(thinEvent, now)), 400, "FAILED_TO_CONSTRUCT_STRIPE_EVENT"],
    [await send(malformed, signature(malformed, now)), 400, "FAILED_TO_CONSTRUCT_STRIPE_EVENT"],
    [await send(rejectedEvent, signature(rejectedEvent, now)), 400, "STRIPE_WEBHOOK_ERROR"],
  ] as const;
  return cases.map(([observed, status, code]) => {
    expect(observed).toMatchObject({ status, output: { code } });
    return observed;
  });
});

compatScenario(
  "Stripe mutates subscription state before lifecycle webhook callbacks",
  async (ctx) => {
    const profile = "stripe-subscriptions";
    const owner = ctx.actor("stripe-webhook-owner", profile);
    const hook = ctx.actor("stripe-signed-event", profile);
    const base = `${ctx.baseURL}${authProfilePath(profile)}`;
    const signup = await owner.client.signUp.email({
      name: "Stripe Webhook Lifecycle",
      email: ctx.uniqueEmail("stripe-webhook-owner"),
      password: "password123",
    });
    expect(signup.error).toBeNull();
    const reference = signup.data!.user.id;
    const now = Math.floor(Date.now() / 1000);
    const send = async (
      type: string,
      object: Record<string, unknown>,
      expectedHooks: string[],
      throwFromHook = false,
    ) => {
      const body = JSON.stringify({ type, data: { object }, expectedHooks, throwFromHook });
      const response = await hook.fetch(`${base}/stripe/webhook`, {
        method: "POST",
        headers: { "content-type": "application/json", "stripe-signature": signature(body, now) },
        body,
      });
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ success: true });
    };
    const list = async () => {
      const response = await owner.fetch(`${base}/subscription/list`);
      expect(response.status).toBe(200);
      return response.json();
    };
    const checkout = {
      mode: "subscription",
      subscription: "sub_webhook_trial",
      client_reference_id: reference,
      metadata: { subscriptionId: "webhook-pending" },
    };
    await send("checkout.session.completed", checkout, ["TrialStarted", "CheckoutCompleted"]);
    const trial = await list();
    expect(trial).toMatchObject([
      {
        id: "webhook-pending",
        status: "trialing",
        stripeSubscriptionId: "sub_webhook_trial",
        trialStart: "2025-01-01T00:00:00.000Z",
        seats: 2,
        priceId: "price_yearly",
      },
    ]);

    const active = {
      id: "sub_webhook_trial",
      customer: "cus_webhook_fixture",
      status: "active",
      cancel_at_period_end: true,
      schedule: { id: "sched_webhook" },
      items: {
        data: [
          {
            price: { id: "price_yearly", recurring: { interval: "year" } },
            current_period_start: 1735689600,
            current_period_end: 1767225600,
            quantity: 4,
          },
        ],
      },
    };
    await send("customer.subscription.updated", active, [
      "CancellationScheduled",
      "Updated",
      "TrialEnded",
    ]);
    await send("customer.subscription.updated", active, ["Updated"], true);
    const current = await list();
    expect(current).toMatchObject([
      {
        id: "webhook-pending",
        status: "active",
        seats: 4,
        cancelAtPeriodEnd: true,
        stripeScheduleId: "sched_webhook",
      },
    ]);

    const retrial = { ...active, status: "trialing", cancel_at_period_end: false };
    await send("customer.subscription.updated", retrial, ["Updated"]);
    await send("customer.subscription.updated", { ...retrial, status: "incomplete_expired" }, [
      "Updated",
      "TrialExpired",
    ]);
    const afterTrialExpired = await list();
    expect(afterTrialExpired).toEqual([]);

    await send(
      "customer.subscription.deleted",
      {
        id: active.id,
        ended_at: 1767225600,
        cancel_at_period_end: false,
      },
      ["Deleted"],
    );
    expect(await list()).toEqual([]);

    const dashboard = { ...active, id: "sub_webhook_dashboard", cancel_at_period_end: false };
    await send("customer.subscription.created", dashboard, ["DashboardCreated"]);
    await send("customer.subscription.created", dashboard, []);
    const created = await list();
    expect(created).toMatchObject([
      {
        status: "active",
        stripeSubscriptionId: "sub_webhook_dashboard",
        seats: 4,
        cancelAtPeriodEnd: false,
        priceId: "price_yearly",
      },
    ]);
    return { trial, current, afterTrialExpired, created };
  },
);
