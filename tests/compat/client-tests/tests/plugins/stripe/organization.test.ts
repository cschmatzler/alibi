import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

const renamedCustomer = {
  level: "info",
  message: 'Synced organization name to Stripe: "Original" → "Renamed"',
};

for (const [title, query] of [
  ["Stripe syncs organization names and seats and blocks deletion with an active subscription", ""],
  [
    "Stripe memory storage syncs organization names and seats and retains active organizations",
    "?storage=memory",
  ],
] as const) {
  compatScenario(title, async (ctx) => {
    return assertExactJsonModel(
      {
        name: "Renamed",
        nameSyncLogs: [renamedCustomer],
        seatsAfterAdd: 2,
        seatsAfterRemove: 1,
        blocked: {
          code: "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION",
          message: "Cannot delete organization with active subscription",
        },
        organizationStillExists: true,
        calls: [
          "customer:read",
          "customer:rename",
          "subscription:read",
          "subscription:seats:2",
          "subscription:read",
          "subscription:seats:1",
          "subscription:list:first",
          "subscription:list:next",
        ],
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/stripe-organization${query}`);
        expect(response.status).toBe(200);
        return response;
      },
    );
  });
}

compatScenario(
  "Stripe organization billing runs without installing subscription routes",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/stripe-organization?scenario=organization-only",
      expectedJson: {
        name: "Renamed",
        nameSyncLogs: [renamedCustomer],
        seatsAfterAdd: null,
        seatsAfterRemove: null,
        blocked: {
          code: "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION",
          message: "Cannot delete organization with active subscription",
        },
        organizationStillExists: true,
        subscriptionRoutesPresent: false,
        calls: [
          "customer:read",
          "customer:rename",
          "subscription:list:first",
          "subscription:list:next",
        ],
      },
    });
    expect(response.status).toBe(200);
    return response.body;
  },
);

compatScenario(
  "Stripe organization customer callbacks preserve defaults and defer linking until accepted",
  async (ctx) => {
    const session = {
      id: "cs_org_checkout",
      url: "https://billing.fixture.test/org-checkout",
      redirect: false,
    };
    return assertExactJsonModel(
      {
        failed: {
          code: "UNABLE_TO_CREATE_CUSTOMER",
          message: "Unable to create customer",
        },
        linkAfterFailure: null,
        checkout: {
          ...session,
          items: [
            { price: "price_monthly", quantity: 1 },
            { price: "price_seat", quantity: 1 },
          ],
        },
        seatOnly: { ...session, items: [{ price: "price_monthly", quantity: 1 }] },
        withoutSeat: { ...session, items: [{ price: "price_monthly", quantity: 4 }] },
        linked: "cus_org_checkout",
        parameters: {
          name: "Original",
          description: "Callback description",
          customerType: "organization",
          organizationMatches: true,
          fallback: "callback-fallback",
          preferred: "checkout",
          callbackOnly: "callback",
          onlyNullPresent: false,
        },
        calls: [
          "customer:search",
          "customer:parameters",
          "customer:create",
          "customer:callback",
          "customer:search",
          "subscription:checkout-list",
          "price:read",
          "checkout:create",
          "subscription:checkout-list",
          "price:read",
          "checkout:create",
          "subscription:checkout-list",
          "price:read",
          "checkout:create",
        ],
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/stripe-organization?scenario=customer`);
        expect(response.status).toBe(200);
        return response;
      },
    );
  },
);

for (const [title, scenario, seatUpdates] of [
  [
    "Stripe skips a seat update when the quantity already matches",
    "existing-quantity",
    ["subscription:seats:1"],
  ],
  ["Stripe skips seat updates when subscription items are missing", "missing-items", []],
] as const) {
  compatScenario(title, async (ctx) => {
    const response = await ctx.rawRequest({
      path: `/api/auth/__test/stripe-organization?scenario=${scenario}`,
      expectedJson: {
        name: "Renamed",
        nameSyncLogs: [renamedCustomer],
        seatsAfterAdd: 1,
        seatsAfterRemove: 1,
        blocked: {
          code: "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION",
          message: "Cannot delete organization with active subscription",
        },
        organizationStillExists: true,
        calls: [
          "customer:read",
          "customer:rename",
          "subscription:read",
          "subscription:read",
          ...seatUpdates,
          "subscription:list:first",
          "subscription:list:next",
        ],
      },
    });
    expect(response.status).toBe(200);
    return response.body;
  });
}

compatScenario("Stripe records a deleted customer during an organization rename", async (ctx) => {
  const response = await ctx.rawRequest({
    path: "/api/auth/__test/stripe-organization?scenario=deleted-customer",
    expectedJson: {
      name: "Renamed",
      nameSyncLogs: [{ level: "warn", message: "Stripe customer cus_org was deleted" }],
      seatsAfterAdd: 2,
      seatsAfterRemove: 1,
      blocked: {
        code: "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION",
        message: "Cannot delete organization with active subscription",
      },
      organizationStillExists: true,
      calls: [
        "customer:read",
        "subscription:read",
        "subscription:seats:2",
        "subscription:read",
        "subscription:seats:1",
        "subscription:list:first",
        "subscription:list:next",
      ],
    },
  });
  expect(response.status).toBe(200);
  return response.body;
});

compatScenario(
  "Stripe logs failed organization and seat synchronization and retains local writes",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/stripe-organization?scenario=remote-errors",
      expectedJson: {
        name: "Renamed",
        nameSyncLogs: [
          {
            level: "error",
            message: "Failed to sync organization to Stripe: Customer update unavailable",
          },
        ],
        seatSyncLogs: Array.from({ length: 2 }, () => ({
          level: "error",
          message: "Failed to sync seats to Stripe: Seat update unavailable",
        })),
        seatsAfterAdd: 1,
        seatsAfterRemove: 1,
        blocked: {
          code: "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION",
          message: "Cannot delete organization with active subscription",
        },
        organizationStillExists: true,
        calls: [
          "customer:read",
          "customer:rename",
          "subscription:read",
          "subscription:seats:2",
          "subscription:read",
          "subscription:seats:1",
          "subscription:list:first",
          "subscription:list:next",
        ],
      },
    });
    expect(response.status).toBe(200);
    return response.body;
  },
);
