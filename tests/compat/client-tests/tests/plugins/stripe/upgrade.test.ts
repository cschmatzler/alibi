import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import type { BetterAuthClientPlugin } from "@better-auth/core";
import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import {
  assertExactJsonModel,
  assertExactJsonModelPayload,
  exactJsonResponseOptions,
} from "../../../support/assurance/exact-json";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";
import { exactStripeSignup } from "./signup-response";

const profile = "stripe-subscriptions";
const subscriptionPath = `${authProfilePath(profile)}/subscription`;
const requireReference = createRequire(
  new URL("../../../../reference-server/package.json", import.meta.url),
);

function requestUpgrade(
  fetch: typeof globalThis.fetch,
  baseURL: string,
  payload: Record<string, unknown>,
) {
  return fetch(`${baseURL}${subscriptionPath}/upgrade`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
    redirect: "manual",
  });
}

async function upgrade(
  fetch: typeof globalThis.fetch,
  baseURL: string,
  payload: Record<string, unknown>,
  model?: Parameters<typeof assertExactJsonModel>[0],
) {
  const response = await requestUpgrade(fetch, baseURL, payload);
  const data = await response.json();
  if (model !== undefined) assertExactJsonModelPayload(response, data, model);
  return { status: response.status, data };
}

compatScenario(
  "Stripe creates checkout with protected metadata, pricing, and trial history",
  async (ctx) => {
    const moduleURL = pathToFileURL(requireReference.resolve("@better-auth/stripe/client")).href;
    const { stripeClient } = (await import(/* @vite-ignore */ moduleURL)) as {
      stripeClient(options: { subscription: true }): BetterAuthClientPlugin;
    };
    const rows = [];
    for (const [name, actorName, trial] of [
      ["Stripe Upgrade New", "stripe-upgrade-new", 7],
      ["Stripe Trial History", "stripe-upgrade-trial", null],
    ] as const) {
      const owner = ctx.actor(actorName, profile);
      const email = ctx.uniqueEmail(actorName);
      const signup = await owner.client.signUp.email({
        name,
        email,
        password: "password123",
        fetchOptions: exactStripeSignup(ctx.baseURL, email),
      });
      expect(signup.error).toBeNull();

      const client = createAuthClient({
        baseURL: `${ctx.baseURL}${authProfilePath(profile)}`,
        plugins: [stripeClient({ subscription: true })],
        fetchOptions: { customFetchImpl: owner.fetch },
      }) as unknown as {
        subscription: {
          upgrade(body: Record<string, unknown>): Promise<{ data: unknown; error: unknown }>;
        };
      };
      const checkout = await client.subscription.upgrade({
        plan: "STANDARD",
        seats: 2,
        successUrl: "/confirmation?x=1",
        cancelUrl: "/billing",
        disableRedirect: true,
        metadata: { userId: "spoof", subscriptionId: "spoof", label: "request" },
        fetchOptions: exactJsonResponseOptions(200, {
          id: "cs_upgrade",
          url: "https://billing.fixture.test/checkout",
          price: "price_monthly",
          quantity: 2,
          trial,
          redirect: false,
        }),
      });
      expect(checkout).toMatchObject({
        error: null,
        data: { id: "cs_upgrade", price: "price_monthly", quantity: 2, trial, redirect: false },
      });
      const retry = await upgrade(
        owner.fetch,
        ctx.baseURL,
        {
          plan: "Metered",
          seats: 3,
          successUrl: "/confirmation?x=1",
          cancelUrl: "/billing",
        },
        {
          id: "cs_upgrade",
          url: "https://billing.fixture.test/checkout",
          price: "price_metered",
          quantity: null,
          trial: null,
          redirect: true,
        },
      );
      expect(retry).toMatchObject({
        status: 200,
        data: {
          id: "cs_upgrade",
          price: "price_metered",
          quantity: null,
          trial: null,
          redirect: true,
        },
      });
      rows.push({ checkout, retry });
    }
    return rows;
  },
);

compatScenario(
  "Stripe combines Checkout callback options with protected routing and request fields",
  async (ctx) => {
    const owner = ctx.actor("stripe-checkout-options", profile);
    const signup = await owner.client.signUp.email({
      name: "Stripe Checkout Options",
      email: ctx.uniqueEmail("stripe-checkout-options"),
      password: "password123",
    });
    expect(signup.error).toBeNull();
    const expected: Record<string, Parameters<typeof assertExactJsonModel>[0]> = {
      id: "cs_checkout_options",
      customer: "cus_upgrade_new",
      customerEmail: null,
      successUrl: `${ctx.baseURL}${authProfilePath(profile)}//subscription/success?callbackURL=%2F&checkoutSessionId={CHECKOUT_SESSION_ID}`,
      cancelUrl: `${ctx.baseURL}/`,
      mode: "subscription",
      items: [{ price: "price_monthly", quantity: 3 }, { price: "price_shared" }],
      clientReferenceMatches: true,
      subscriptionMetadataMatches: true,
      label: "checkout",
      subscriptionLabel: "subscription",
      trial: 7,
      trialSettings: { end_behavior: { missing_payment_method: "cancel" } },
      promotionCodes: true,
      billingAddressCollection: "required",
      idempotencyKey: "checkout-matrix",
      stripeAccount: "acct_checkout",
      stripeContext: "acct_parent",
      apiVersion: "2026-11-18.endive",
      timeout: 1250,
      redirect: true,
    };
    const checkout = async (
      input: Record<string, unknown>,
      model: Parameters<typeof assertExactJsonModel>[0],
    ) => {
      const data = await assertExactJsonModel(model, async () => {
        const response = await requestUpgrade(owner.fetch, ctx.baseURL, input);
        expect(response.status).toBe(200);
        return response;
      });
      return { status: 200, data };
    };
    const override = await checkout(
      {
        plan: "standard",
        seats: 3,
        locale: "fr",
        metadata: { matrix: "callback", variant: "override", label: "request" },
      },
      { ...expected, locale: "fr", customerUpdate: { name: "never" } },
    );
    const defaults = await checkout(
      {
        plan: "standard",
        seats: 3,
        metadata: { matrix: "callback", variant: "defaults" },
      },
      { ...expected, locale: "de", customerUpdate: { address: "auto", name: "auto" } },
    );
    return { override, defaults };
  },
);

compatScenario(
  "Stripe upgrades active subscriptions through a portal, a schedule, and prorated item changes",
  async (ctx) => {
    const owner = ctx.actor("stripe-upgrade-active", profile);
    const signup = await owner.client.signUp.email({
      name: "Stripe Upgrade Active",
      email: ctx.uniqueEmail("stripe-upgrade-active"),
      password: "password123",
    });
    expect(signup.error).toBeNull();
    const send = (
      body: Record<string, unknown>,
      model?: Parameters<typeof assertExactJsonModel>[0],
    ) =>
      upgrade(
        owner.fetch,
        ctx.baseURL,
        {
          subscriptionId: "sub_upgrade_active",
          returnUrl: "/billing",
          ...body,
        },
        model,
      );

    const same = await send(
      { plan: "standard" },
      {
        code: "ALREADY_SUBSCRIBED_PLAN",
        message: "You're already subscribed to this plan",
      },
    );
    expect(same).toMatchObject({ status: 400, data: { code: "ALREADY_SUBSCRIBED_PLAN" } });
    const unknown = await send(
      { plan: "unknown" },
      {
        code: "SUBSCRIPTION_PLAN_NOT_FOUND",
        message: "Subscription plan not found",
      },
    );
    expect(unknown).toMatchObject({ status: 400, data: { code: "SUBSCRIPTION_PLAN_NOT_FOUND" } });
    const missing = await send(
      { plan: "Standard", subscriptionId: "sub_missing" },
      {
        code: "SUBSCRIPTION_NOT_FOUND",
        message: "Subscription not found",
      },
    );
    expect(missing).toMatchObject({ status: 400, data: { code: "SUBSCRIPTION_NOT_FOUND" } });
    const external = await send(
      { plan: "Standard", returnUrl: "https://untrusted.example/" },
      {
        code: "INVALID_CALLBACK_URL",
        message: "Invalid callbackURL",
      },
    );
    expect(external).toMatchObject({ status: 403, data: { code: "INVALID_CALLBACK_URL" } });

    const portal = await send({ plan: "Standard", annual: true });
    expect(portal).toMatchObject({
      status: 200,
      data: { url: "https://billing.fixture.test/change", redirect: true },
    });
    const scheduled = await send({
      plan: "Metered",
      scheduleAtPeriodEnd: true,
      disableRedirect: true,
    });
    expect(scheduled).toMatchObject({
      status: 200,
      data: { url: `${ctx.baseURL}/billing`, redirect: false },
    });
    const direct = await send({ plan: "Metered" });
    expect(direct).toMatchObject({
      status: 200,
      data: { url: `${ctx.baseURL}/billing`, redirect: true },
    });
    const list = await owner.fetch(`${ctx.baseURL}${subscriptionPath}/list`);
    expect(list.status).toBe(200);
    const rows = await list.json();
    expect(rows).toHaveLength(1);
    const [row] = rows;
    const persisted = { plan: row.plan, seats: row.seats, stripeScheduleId: row.stripeScheduleId };
    expect(persisted).toEqual({ plan: "metered", seats: 0, stripeScheduleId: null });

    return {
      same,
      unknown,
      missing,
      external,
      portal,
      persisted,
      scheduled: {
        ...scheduled,
        data: { ...scheduled.data, url: new URL(scheduled.data.url).pathname },
      },
      direct: { ...direct, data: { ...direct.data, url: new URL(direct.data.url).pathname } },
    };
  },
);
