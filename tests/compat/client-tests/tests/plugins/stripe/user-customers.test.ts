import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "Stripe signup runs user update hooks before notifying the customer callback",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/stripe-user-customers",
      expectedJson: {
        calls: [
          "search:fresh",
          "parameters:fresh",
          "create:fresh",
          "before:cus_fresh",
          "retrieve:cus_fresh",
          "after:cus_fresh",
          "ready:cus_fresh",
          "search:existing",
          "before:cus_existing",
          "retrieve:cus_existing",
          "after:cus_existing",
          "ready:cus_existing",
          "search:blocked",
          "parameters:blocked",
          "create:blocked",
          "before:cus_blocked",
          "search:refused",
          "parameters:refused",
          "create:refused",
          "before:cus_refused",
          "retrieve:cus_refused",
          "after:cus_refused",
          "ready:cus_refused",
        ],
        links: {
          fresh: "cus_fresh",
          existing: "cus_existing",
          blocked: null,
          refused: "cus_refused",
        },
      },
    });
    expect(response.status).toBe(200);
  },
);
