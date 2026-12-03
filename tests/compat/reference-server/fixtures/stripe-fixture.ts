import { memoryAdapter } from "@better-auth/memory-adapter";
import { stripe } from "@better-auth/stripe";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import Stripe from "stripe";

import { stripeOrganizationFixture } from "./stripe-organization-fixture.ts";
import { stripeStartupPricingFixture } from "./stripe-startup-pricing-fixture.ts";
import { stripeUserCustomerFixture } from "./stripe-user-customer-fixture.ts";

export function stripeFixture(options: BetterAuthOptions) {
  const path = "/__test/profiles/stripe/api/auth";
  const noSecretPath = "/__test/profiles/stripe-no-secret/api/auth";
  const subscriptionsPath = "/__test/profiles/stripe-subscriptions/api/auth";
  const stripeClient = new Stripe("sk_test_compat_fixture");
  const server = (basePath: string, stripeWebhookSecret: string) =>
    betterAuth({
      ...options,
      basePath,
      database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
      plugins: [
        stripe({
          stripeClient,
          stripeWebhookSecret,
          onEvent: async (event) => {
            if (String(event.type) === "fixture.reject") throw new Error("fixture rejected event");
          },
        }),
      ],
    });
  const active = server(path, "whsec_compat_fixture");
  const noSecret = server(noSecretPath, "");
  const data = {
    user: [] as { id: string; email: string; stripeCustomerId?: string }[],
    session: [] as { userId: string; token: string }[],
    account: [],
    verification: [],
    subscription: [] as {
      id: string;
      referenceId: string;
      plan: string;
      status: string;
      billingInterval: string;
      stripeCustomerId?: string;
      stripeSubscriptionId?: string;
      cancelAtPeriodEnd?: boolean;
      seats?: number;
      trialEnd?: Date;
      endedAt?: Date;
    }[],
  };
  const requireFixture = (condition: unknown, message: string) => {
    if (!condition) throw new Error(message);
  };
  const hookCalls: string[] = [];
  const diagnostics: { level: string; message: string }[] = [];
  let planLoads = 0;
  const subscriptionHook = (
    name: string,
    subscription: { stripeSubscriptionId?: string },
    stripeId?: string,
  ) => {
    requireFixture(
      subscription.stripeSubscriptionId &&
        (stripeId === undefined || subscription.stripeSubscriptionId === stripeId),
      "Subscription callback did not receive the saved row",
    );
    hookCalls.push(name);
  };
  const upgradeItems = [
    { id: "si_base", price: { id: "price_monthly" }, quantity: 1 },
    { id: "si_shared", price: { id: "price_shared" }, quantity: 2 },
  ];
  const remoteClient = {
    webhooks: stripeClient.webhooks,
    customers: {
      search: async () => ({ data: [] }),
      create: async (params: Stripe.CustomerCreateParams) => {
        requireFixture(
          params.metadata?.customerType === "user" && params.metadata.userId !== "spoof",
          "Invalid Stripe customer metadata",
        );
        return { id: "cus_upgrade_new" };
      },
    },
    prices: {
      list: async (params: Stripe.PriceListParams) => {
        requireFixture(params.active === true && params.limit === 1, "Invalid price lookup");
        switch (params.lookup_keys?.[0]) {
          case "monthly-preferred":
            return { data: [{ id: "price_lookup_monthly", recurring: { usage_type: "metered" } }] };
          case "annual-preferred":
            return { data: [{ id: "price_lookup_annual", recurring: { usage_type: "licensed" } }] };
          case "empty":
            return { data: [] };
          case "null-first":
            return { data: [null, { id: "price_should_not_be_used" }] };
          case "missing-data":
            return {};
          default:
            throw new Error("Price lookup unavailable");
        }
      },
      retrieve: async (id: string) => ({
        id,
        recurring: { usage_type: id === "price_metered" ? "metered" : "licensed" },
      }),
    },
    billingPortal: {
      sessions: {
        create: async (params: Stripe.BillingPortal.SessionCreateParams) => {
          if (params.customer === "cus_upgrade_active") {
            const flow = params.flow_data;
            requireFixture(
              flow?.subscription_update_confirm?.subscription === "sub_upgrade_active" &&
                flow.subscription_update_confirm.items?.[0]?.id === "si_base" &&
                flow.subscription_update_confirm.items?.[0]?.price === "price_yearly" &&
                flow.after_completion?.redirect?.return_url === params.return_url,
              "Unexpected billing portal upgrade",
            );
            return { url: "https://billing.fixture.test/change" };
          }
          if (params.customer !== "cus_fixture") throw new Error("Unexpected fixture customer");
          return {
            url: `https://billing.fixture.test/${params.flow_data?.type === "subscription_cancel" ? "cancel" : "portal"}`,
          };
        },
      },
    },
    checkout: {
      sessions: {
        create: async (
          params: Stripe.Checkout.SessionCreateParams,
          requestOptions?: Stripe.RequestOptions,
        ) => {
          if (params.metadata?.matrix === "pricing") {
            return {
              id: "cs_pricing",
              price: params.line_items?.[0]?.price ?? null,
              quantity: params.line_items?.[0]?.quantity ?? null,
              trial: params.subscription_data?.trial_period_days ?? null,
              successUrl: params.success_url,
              cancelUrl: params.cancel_url,
              locale: params.locale,
            };
          }
          if (params.metadata?.matrix === "callback") {
            return {
              id: "cs_checkout_options",
              customer: params.customer,
              customerEmail: params.customer_email ?? null,
              customerUpdate: params.customer_update ?? null,
              successUrl: params.success_url,
              cancelUrl: params.cancel_url,
              locale: params.locale,
              mode: params.mode,
              items: params.line_items,
              clientReferenceMatches: params.client_reference_id === params.metadata.referenceId,
              subscriptionMetadataMatches:
                params.metadata.subscriptionId ===
                params.subscription_data?.metadata?.subscriptionId,
              label: params.metadata.label,
              subscriptionLabel: params.subscription_data?.metadata?.label,
              trial: params.subscription_data?.trial_period_days,
              trialSettings: params.subscription_data?.trial_settings,
              promotionCodes: params.allow_promotion_codes,
              billingAddressCollection: params.billing_address_collection,
              idempotencyKey: requestOptions?.idempotencyKey,
              stripeAccount: requestOptions?.stripeAccount,
              stripeContext: requestOptions?.stripeContext,
              apiVersion: requestOptions?.apiVersion,
              timeout: requestOptions?.timeout,
            };
          }
          requireFixture(
            params.mode === "subscription" &&
              params.customer === "cus_upgrade_new" &&
              params.customer_update?.name === "auto" &&
              params.success_url?.includes(
                "/subscription/success?callbackURL=%2Fconfirmation%3Fx%3D1&checkoutSessionId={CHECKOUT_SESSION_ID}",
              ) &&
              params.cancel_url?.endsWith("/billing") &&
              params.metadata?.userId !== "spoof" &&
              params.metadata?.referenceId === params.client_reference_id &&
              params.metadata?.subscriptionId &&
              params.metadata.subscriptionId !== "spoof" &&
              params.metadata.subscriptionId ===
                params.subscription_data?.metadata?.subscriptionId &&
              params.metadata.label === "checkout" &&
              params.subscription_data.metadata?.label === "subscription" &&
              params.locale === "en",
            "Unexpected checkout parameters",
          );
          return {
            id: "cs_upgrade",
            url: "https://billing.fixture.test/checkout",
            price: params.line_items?.[0]?.price ?? null,
            quantity: params.line_items?.[0]?.quantity ?? null,
            trial: params.subscription_data?.trial_period_days ?? null,
          };
        },
        retrieve: async (id: string) => {
          if (id !== "cs_fixture" && id !== "cs_unpaid")
            throw new Error("Unknown fixture checkout");
          return {
            metadata: { subscriptionId: "pending" },
            subscription: { id: "sub_checkout" },
            payment_status: id === "cs_unpaid" ? "unpaid" : "paid",
          };
        },
      },
    },
    subscriptions: {
      list: async (params: Stripe.SubscriptionListParams) => ({
        data:
          params.customer === "cus_upgrade_active"
            ? [
                {
                  id: "sub_upgrade_active",
                  status: "active",
                  schedule: "sched_previous",
                  items: { data: upgradeItems },
                },
              ]
            : [],
      }),
      retrieve: async (id: string) => {
        if (id === "sub_fixture") return { id, status: "active", cancel_at_period_end: true };
        if (id === "sub_without_items") return { id, items: { data: [] } };
        if (id === "sub_webhook_trial") {
          return {
            id,
            status: "trialing",
            cancel_at_period_end: false,
            trial_start: 1735689600,
            trial_end: 1738368000,
            items: {
              data: [
                {
                  price: { id: "price_yearly", recurring: { interval: "year" } },
                  current_period_start: 1735689600,
                  current_period_end: 1767225600,
                  quantity: 2,
                },
              ],
            },
          };
        }
        if (id === "sub_checkout") {
          return {
            id,
            status: "active",
            cancel_at_period_end: false,
            trial_start: 1735689600,
            trial_end: 1738368000,
            ended_at: 1704067200,
            items: {
              data: [
                {
                  price: { id: "price_yearly", recurring: { interval: "year" } },
                  current_period_start: 0,
                  current_period_end: 1767225600,
                  quantity: 2.5,
                },
              ],
            },
          };
        }
        throw new Error("Unknown fixture subscription");
      },
      update: async (id: string, params: Stripe.SubscriptionUpdateParams) => {
        if (id === "sub_upgrade_active") {
          requireFixture(
            params.items?.[0]?.id === "si_base" &&
              params.items[0].price === "price_metered" &&
              params.items[0].quantity === undefined &&
              params.items[1]?.id === "si_shared" &&
              params.items[1].deleted === true &&
              params.items[2]?.price === "price_extra" &&
              params.proration_behavior === "always_invoice",
            "Unexpected direct subscription upgrade",
          );
          return {};
        }
        if (id !== "sub_fixture" || params.cancel_at_period_end !== false) {
          throw new Error("Unexpected fixture update");
        }
        return { id, status: "active", cancel_at_period_end: false };
      },
    },
    subscriptionSchedules: {
      list: async () => ({
        data: [
          {
            id: "sched_previous",
            status: "active",
            subscription: { id: "sub_upgrade_active" },
            metadata: { source: "@better-auth/stripe" },
          },
        ],
      }),
      release: async (id: string) =>
        requireFixture(id === "sched_previous", "Unexpected schedule release"),
      create: async (params: Stripe.SubscriptionScheduleCreateParams) => {
        requireFixture(
          params.from_subscription === "sub_upgrade_active",
          "Unexpected schedule subscription",
        );
        return {
          id: "sched_next",
          phases: [
            {
              start_date: 1000,
              end_date: 2000,
              items: [
                { price: { id: "price_monthly" }, quantity: 1 },
                { price: "price_shared", quantity: 2 },
              ],
            },
          ],
        };
      },
      update: async (id: string, params: Stripe.SubscriptionScheduleUpdateParams) => {
        requireFixture(
          id === "sched_next" &&
            params.metadata?.source === "@better-auth/stripe" &&
            params.phases?.[0]?.start_date === 1000 &&
            params.phases[1]?.start_date === 2000 &&
            params.phases[1].items[0]?.price === "price_metered" &&
            params.phases[1].items[0].quantity === undefined &&
            params.phases[1].items[1]?.price === "price_extra",
          "Unexpected subscription schedule",
        );
      },
    },
  } as unknown as Stripe;
  const subscriptions = betterAuth({
    ...options,
    baseURL: `${options.baseURL}${subscriptionsPath}/`,
    basePath: subscriptionsPath,
    database: memoryAdapter(data),
    logger: {
      level: "info",
      log(level, message) {
        if (message.startsWith("Stripe webhook ") || message.startsWith("Stripe webhook:")) {
          diagnostics.push({ level, message });
        }
      },
    },
    databaseHooks: {
      user: {
        create: {
          after: async (user) => {
            if (user.name === "Stripe Webhook Lifecycle") {
              data.subscription.push({
                id: "webhook-pending",
                plan: "standard",
                status: "incomplete",
                billingInterval: "month",
                referenceId: user.id,
                stripeCustomerId: "cus_webhook_fixture",
              });
            }
            if (user.name === "Stripe Webhook Diagnostics") {
              const stored = data.user.find((record) => record.id === user.id);
              if (stored) stored.stripeCustomerId = "cus_diagnostics";
              for (const status of ["incomplete", "canceled"]) {
                data.subscription.push({
                  id: `diagnostics-${status}`,
                  plan: "standard",
                  status,
                  billingInterval: "month",
                  referenceId: user.id,
                  stripeCustomerId: "cus_diagnostics",
                });
              }
            }
            if (user.name === "Stripe Upgrade Active") {
              data.subscription.push({
                id: "upgrade-active",
                referenceId: user.id,
                plan: "standard",
                status: "active",
                billingInterval: "month",
                seats: 1,
                stripeCustomerId: "cus_upgrade_active",
                stripeSubscriptionId: "sub_upgrade_active",
              });
            }
            if (user.name === "Stripe Trial History") {
              data.subscription.push({
                id: "previous-trial",
                referenceId: user.id,
                plan: "standard",
                status: "canceled",
                billingInterval: "month",
                trialEnd: new Date("2026-01-01T00:00:00.000Z"),
              });
            }
            if (user.name === "Stripe Lifecycle") {
              data.subscription.push(
                {
                  id: "lifecycle",
                  referenceId: user.id,
                  plan: "Standard",
                  status: "active",
                  billingInterval: "month",
                  stripeCustomerId: "cus_fixture",
                  stripeSubscriptionId: "sub_fixture",
                  cancelAtPeriodEnd: true,
                },
                {
                  id: "pending",
                  referenceId: user.id,
                  plan: "Standard",
                  status: "incomplete",
                  billingInterval: "month",
                  endedAt: new Date("2023-01-01T00:00:00.000Z"),
                },
              );
            }
            if (user.name !== "Stripe Subscriber") return;
            for (const [id, plan, status, billingInterval] of [
              ["annual", "sTANDArd", "active", "year"],
              ["old", "Standard", "canceled", "month"],
              ["trial", "Standard", "trialing", "month"],
              ["unknown", "Unlisted", "active", "year"],
            ] as const) {
              data.subscription.push({ id, plan, status, billingInterval, referenceId: user.id });
            }
          },
        },
      },
    },
    plugins: [
      stripe({
        stripeClient: remoteClient,
        stripeWebhookSecret: "whsec_compat_fixture",
        onEvent: async (event) => {
          const {
            expectedHooks: expected,
            expectedDiagnostics,
            expectedPlanLoads,
          } = event as Stripe.Event & {
            expectedHooks?: string[];
            expectedDiagnostics?: typeof diagnostics;
            expectedPlanLoads?: number;
          };
          if (expectedPlanLoads !== undefined) {
            requireFixture(
              expectedPlanLoads === planLoads,
              `Unexpected Stripe plan source calls: ${planLoads}`,
            );
          }
          const actualDiagnostics = diagnostics.splice(0);
          if (expectedDiagnostics) {
            requireFixture(
              JSON.stringify(actualDiagnostics) === JSON.stringify(expectedDiagnostics),
              `Unexpected Stripe diagnostics ${JSON.stringify(actualDiagnostics)}`,
            );
          }
          const actual = hookCalls.splice(0);
          if (expected) {
            requireFixture(
              JSON.stringify(actual) === JSON.stringify(expected),
              `Unexpected subscription callbacks ${actual}`,
            );
          }
        },
        subscription: {
          enabled: true,
          plans: () => {
            planLoads++;
            return [
              {
                name: "Standard",
                priceId: "price_monthly",
                annualDiscountPriceId: "price_yearly",
                limits: { seats: 3 },
                lineItems: [{ price: "price_shared" }],
                freeTrial: {
                  days: 7,
                  onTrialStart: async (subscription) =>
                    subscriptionHook("TrialStarted", subscription),
                  onTrialEnd: async ({ subscription }) =>
                    subscriptionHook("TrialEnded", subscription),
                  onTrialExpired: async (subscription) => {
                    requireFixture(
                      subscription.status === "incomplete_expired",
                      "Trial expiry did not receive the updated status",
                    );
                    subscriptionHook("TrialExpired", subscription);
                  },
                },
              },
              {
                name: "Metered",
                priceId: "price_metered",
                lineItems: [{ price: "price_extra" }],
                prorationBehavior: "always_invoice",
              },
              {
                name: "Lookup Preferred",
                priceId: "price_monthly",
                annualDiscountPriceId: "price_yearly",
                lookupKey: "monthly-preferred",
                annualDiscountLookupKey: "annual-preferred",
              },
              {
                name: "Lookup Fallback",
                priceId: "price_metered",
                annualDiscountPriceId: "price_metered",
                lookupKey: "empty",
                annualDiscountLookupKey: "null-first",
              },
              {
                name: "Lookup Unavailable",
                priceId: "price_metered",
                annualDiscountPriceId: "price_metered",
                lookupKey: "rejected",
                annualDiscountLookupKey: "missing-data",
              },
            ];
          },
          getCheckoutSessionParams: (_input, _request, ctx) => {
            const metadata = ctx.body.metadata as Record<string, unknown> | undefined;
            const params: Partial<Stripe.Checkout.SessionCreateParams> = {
              mode: "payment",
              locale: "en",
              metadata: { label: "checkout", referenceId: "spoof" },
              subscription_data: { metadata: { label: "subscription", subscriptionId: "spoof" } },
            };
            if (metadata?.matrix !== "callback") return { params };
            return {
              params: {
                ...params,
                customer: "cus_callback",
                customer_email: "callback@stripe-fixture.test",
                customer_update: metadata.variant === "override" ? { name: "never" } : undefined,
                success_url: "https://callback.stripe-fixture.test/success",
                cancel_url: "https://callback.stripe-fixture.test/cancel",
                line_items: [{ price: "price_callback", quantity: 99 }],
                client_reference_id: "callback_reference",
                locale: "de",
                allow_promotion_codes: true,
                billing_address_collection: "required",
                subscription_data: {
                  ...params.subscription_data,
                  trial_settings: { end_behavior: { missing_payment_method: "cancel" } },
                },
              },
              options: {
                idempotencyKey: "checkout-matrix",
                stripeAccount: "acct_checkout",
                stripeContext: "acct_parent",
                apiVersion: "2026-11-18.endive",
                timeout: 1250,
              },
            };
          },
          onSubscriptionComplete: async ({ subscription, stripeSubscription }) => {
            subscriptionHook("CheckoutCompleted", subscription, stripeSubscription.id);
            const stored = data.user.find((record) => record.id === subscription.referenceId);
            if (stored) stored.stripeCustomerId = subscription.stripeCustomerId;
          },
          onSubscriptionCreated: async ({ subscription, stripeSubscription }) =>
            subscriptionHook("DashboardCreated", subscription, stripeSubscription.id),
          onSubscriptionCancel: async ({ subscription, stripeSubscription }) =>
            subscriptionHook("CancellationScheduled", subscription, stripeSubscription.id),
          onSubscriptionUpdate: async ({ event, subscription, stripeSubscription }) => {
            subscriptionHook("Updated", subscription, stripeSubscription.id);
            if ((event as Stripe.Event & { throwFromHook?: boolean }).throwFromHook) {
              throw new Error("fixture subscription hook failed");
            }
          },
          onSubscriptionDeleted: async ({ subscription, stripeSubscription }) =>
            subscriptionHook("Deleted", subscription, stripeSubscription.id),
        },
      }),
    ],
  });
  const handle = (request: Request, pathname: string) => {
    if (pathname === "/__test/stripe-subscription-signup-state" && request.method === "GET") {
      const email = new URL(request.url).searchParams.get("email");
      const user = data.user.find((row) => row.email === email);
      const sessions = user ? data.session.filter((row) => row.userId === user.id) : [];
      return Response.json({ user: user ?? null, tokens: sessions.map(({ token }) => token) });
    }
    if (pathname === "/api/auth/__test/stripe-startup-pricing" && request.method === "GET") {
      return stripeStartupPricingFixture(options, new URL(request.url).origin);
    }
    if (pathname === "/api/auth/__test/stripe-user-customers" && request.method === "GET") {
      return stripeUserCustomerFixture(options, new URL(request.url).origin);
    }
    if (pathname === "/api/auth/__test/stripe-organization" && request.method === "GET") {
      const url = new URL(request.url);
      return stripeOrganizationFixture(options, url.origin, url.searchParams.get("scenario"));
    }
    if (pathname.startsWith(`${path}/`)) return active.handler(request);
    if (pathname.startsWith(`${noSecretPath}/`)) return noSecret.handler(request);
    if (pathname.startsWith(`${subscriptionsPath}/`)) {
      return subscriptions.$context.then(() => {
        planLoads = 0;
        return subscriptions.handler(request);
      });
    }
    return undefined;
  };
  return Object.assign(handle, {
    reset() {
      for (const rows of Object.values(data)) rows.length = 0;
      hookCalls.length = 0;
      diagnostics.length = 0;
    },
  });
}
