import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

const profile = "stripe-subscriptions";
const mount = authProfilePath(profile);

for (const [plan, annual, price, metered, trial] of [
  ["Standard", false, "price_monthly", false, 7],
  ["Standard", true, "price_yearly", false, 7],
  ["Metered", false, "price_metered", true, null],
  ["Metered", true, null, false, null],
  ["Lookup Preferred", false, "price_lookup_monthly", true, null],
  ["Lookup Preferred", true, "price_lookup_annual", false, null],
  ["Lookup Fallback", false, "price_metered", true, null],
  ["Lookup Fallback", true, "price_metered", true, null],
  ["Lookup Unavailable", false, "price_metered", false, null],
  ["Lookup Unavailable", true, "price_metered", false, null],
] as const) {
  compatScenario(
    `Stripe Checkout prices ${plan} on the ${annual ? "annual" : "monthly"} tier`,
    async (ctx) => {
      const owner = ctx.actor("checkout-pricing", profile);
      const signup = await owner.client.signUp.email({
        name: "Stripe Checkout Pricing",
        email: ctx.uniqueEmail("checkout-pricing"),
        password: "password123",
      });
      expect(signup.error).toBeNull();
      const destinations = [
        { successUrl: undefined, cancelUrl: undefined, disableRedirect: false },
        { successUrl: "", cancelUrl: "", disableRedirect: true },
        {
          successUrl: "/confirmation?paid=✓&plan=plus",
          cancelUrl: "/billing#payment",
          disableRedirect: false,
        },
        {
          successUrl: `${ctx.baseURL}/done`,
          cancelUrl: `${ctx.baseURL}/return`,
          disableRedirect: true,
        },
      ];
      for (const seats of [undefined, 0, 1, 2.5, 4]) {
        for (const locale of [undefined, "", "auto", "fr", "ja"]) {
          for (const { successUrl, cancelUrl, disableRedirect } of destinations) {
            const expected: Parameters<typeof assertExactJsonModel>[0] =
              price === null
                ? { message: "Price ID not found for the selected plan" }
                : {
                    id: "cs_pricing",
                    price,
                    quantity: metered ? null : seats || 1,
                    trial,
                    successUrl: `${ctx.baseURL}${mount}//subscription/success?callbackURL=${encodeURIComponent(successUrl ?? "/")}&checkoutSessionId={CHECKOUT_SESSION_ID}`,
                    cancelUrl: cancelUrl?.startsWith(ctx.baseURL)
                      ? cancelUrl
                      : `${ctx.baseURL}${cancelUrl || "/"}`,
                    locale: locale ?? "en",
                    redirect: !disableRedirect,
                  };
            await assertExactJsonModel(expected, async () => {
              const response = await owner.fetch(`${ctx.baseURL}${mount}/subscription/upgrade`, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({
                  plan,
                  annual,
                  seats,
                  locale,
                  successUrl,
                  cancelUrl,
                  disableRedirect,
                  metadata: { matrix: "pricing" },
                }),
                redirect: "manual",
              });
              expect(response.status).toBe(price === null ? 400 : 200);
              return response;
            });
          }
        }
      }
    },
    [],
    120_000,
  );
}
