import { stripe } from "@better-auth/stripe";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { organization } from "better-auth/plugins";
import type Stripe from "stripe";

const plans = (seatPriceId: string) => [{ name: "Fixture", priceId: "price_base", seatPriceId }];

export async function stripeStartupPricingFixture(base: BetterAuthOptions, baseURL: string) {
  const cases = [];
  for (const organizations of [false, true]) {
    for (const mode of ["no-subscriptions", "empty-price", "static", "deferred", "rejected"]) {
      let calls = 0;
      const logs: { level: string; message: string }[] = [];
      const gate = Promise.withResolvers<void>();
      const planSource = async () => {
        calls++;
        await gate.promise;
        if (mode === "rejected") throw new Error("Fixture plan source failed");
        return plans("price_seats");
      };
      const subscription =
        mode === "no-subscriptions"
          ? undefined
          : {
              enabled: true as const,
              plans:
                mode === "empty-price"
                  ? plans("")
                  : mode === "static"
                    ? plans("price_seats")
                    : planSource,
            };
      const auth = betterAuth({
        baseURL,
        secret: base.secret,
        logger: {
          level: "error",
          log(level, message) {
            if (
              message.startsWith("seatPriceId is configured on a plan") ||
              message.startsWith("Failed to resolve plans for seat pricing validation:")
            ) {
              logs.push({ level, message });
            }
          },
        },
        plugins: [
          stripe({
            stripeClient: {} as Stripe,
            stripeWebhookSecret: "whsec_startup_fixture",
            organization: { enabled: organizations },
            subscription,
          }),
          ...(organizations ? [organization()] : []),
        ],
      });
      await auth.$context;
      const callsBeforeRelease = calls;
      const logsBeforeRelease = [...logs];
      gate.resolve();
      await new Promise<void>((complete) => setImmediate(complete));
      cases.push({ organizations, mode, callsBeforeRelease, calls, logsBeforeRelease, logs });
    }
  }
  return Response.json(cases);
}
