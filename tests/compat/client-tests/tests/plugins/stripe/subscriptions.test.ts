import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "Stripe lists active and trialing subscriptions for the authorized reference",
  async (ctx) => {
    const profile = "stripe-subscriptions";
    const owner = ctx.actor("stripe-subscriber", profile);
    const anonymous = ctx.actor("stripe-anonymous", profile);
    const signup = await owner.client.signUp.email({
      email: ctx.uniqueEmail("stripe-subscription"),
      password: "password123",
      name: "Stripe Subscriber",
      image: "https://fixture.example/stripe-subscriber.png",
    });
    expect(signup.error).toBeNull();
    const referenceId = signup.data!.user.id;
    const list = async (actor = owner, query = "") => {
      const response = await actor.fetch(
        `${ctx.baseURL}${authProfilePath(profile)}/subscription/list${query}`,
      );
      return { status: response.status, data: (await response.json()) as unknown };
    };
    const subscribed = await list();
    expect(subscribed).toEqual({
      status: 200,
      data: [
        {
          id: "annual",
          referenceId,
          plan: "sTANDArd",
          status: "active",
          billingInterval: "year",
          priceId: "price_yearly",
          limits: { seats: 3 },
        },
        {
          id: "trial",
          referenceId,
          plan: "Standard",
          status: "trialing",
          billingInterval: "month",
          priceId: "price_monthly",
          limits: { seats: 3 },
        },
        { id: "unknown", referenceId, plan: "Unlisted", status: "active", billingInterval: "year" },
      ],
    });
    expect(
      await list(owner, `?referenceId=${encodeURIComponent(referenceId)}&customerType=user`),
    ).toEqual(subscribed);
    const denied = await Promise.all([
      list(anonymous),
      list(owner, "?referenceId=someone-else"),
      list(owner, "?customerType=organization"),
      list(owner, "?customerType=invalid"),
    ]);
    expect(denied).toEqual([
      { status: 401, data: { code: "UNAUTHORIZED", message: "Unauthorized" } },
      {
        status: 400,
        data: { code: "REFERENCE_ID_NOT_ALLOWED", message: "Reference id is not allowed" },
      },
      {
        status: 400,
        data: {
          code: "ORGANIZATION_SUBSCRIPTION_NOT_ENABLED",
          message: "Organization subscription is not enabled",
        },
      },
      {
        status: 400,
        data: {
          code: "VALIDATION_ERROR",
          message: '[query.customerType] Invalid option: expected one of "user"|"organization"',
        },
      },
    ]);
    return { subscribed, denied };
  },
);
