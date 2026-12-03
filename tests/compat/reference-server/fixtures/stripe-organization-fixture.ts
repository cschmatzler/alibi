import { memoryAdapter } from "@better-auth/memory-adapter";
import { stripe } from "@better-auth/stripe";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { organization } from "better-auth/plugins";
import type Stripe from "stripe";

export async function stripeOrganizationFixture(
  options: BetterAuthOptions,
  baseURL: string,
  scenario: string | null,
) {
  const checkoutScenario = scenario === "customer";
  const organizationOnly = scenario === "organization-only";
  const data = {
    user: [],
    account: [],
    session: [],
    verification: [],
    organization: [] as { id: string; name: string; stripeCustomerId?: string }[],
    member: [],
    invitation: [],
    subscription: [] as {
      id: string;
      referenceId: string;
      plan: string;
      status: string;
      stripeCustomerId: string;
      stripeSubscriptionId: string;
      seats: number;
    }[],
  };
  const calls: string[] = [];
  const nameSyncLogs: { level: string; message: string }[] = [];
  const seatSyncLogs: { level: string; message: string }[] = [];
  const remoteErrors = scenario === "remote-errors";
  let quantity = remoteErrors ? 99 : scenario === "existing-quantity" ? 2 : 1;
  let organizationId: string | undefined;
  let customerParameters: Record<string, unknown> | undefined;
  const stripeClient = {
    customers: {
      async search(params: Stripe.CustomerSearchParams) {
        if (!organizationId || !params.query.includes(organizationId) || params.limit !== 1) {
          throw new Error("Unexpected organization customer search");
        }
        calls.push("customer:search");
        return { data: customerParameters ? [{ id: "cus_org_checkout" }] : [] };
      },
      async create(params: Stripe.CustomerCreateParams) {
        if (!checkoutScenario) throw new Error("Unexpected organization customer create");
        const metadata = params.metadata || {};
        customerParameters = {
          name: params.name,
          description: params.description,
          customerType: metadata.customerType,
          organizationMatches: metadata.organizationId === organizationId,
          fallback: metadata.fallback,
          preferred: metadata.preferred,
          callbackOnly: metadata.callbackOnly,
          onlyNullPresent: Object.hasOwn(metadata, "onlyNull"),
        };
        calls.push("customer:create");
        return { id: "cus_org_checkout" };
      },
      async retrieve(id: string) {
        if (id !== "cus_org") throw new Error("Unexpected organization customer");
        calls.push("customer:read");
        if (scenario === "deleted-customer") return { id, deleted: true };
        return { id, name: "Original" };
      },
      async update(id: string, params: Stripe.CustomerUpdateParams) {
        if (id !== "cus_org" || params.name !== "Renamed") {
          throw new Error("Unexpected organization customer update");
        }
        calls.push("customer:rename");
        if (remoteErrors) throw new Error("Customer update unavailable");
      },
    },
    subscriptions: {
      async retrieve(id: string) {
        if (id !== "sub_org") throw new Error("Unexpected organization subscription");
        calls.push("subscription:read");
        if (scenario === "missing-items") return { id, status: "active" };
        return {
          id,
          status: "active",
          items: { data: [{ id: "si_org_seats", price: { id: "price_seat" }, quantity }] },
        };
      },
      async update(id: string, params: Stripe.SubscriptionUpdateParams) {
        const [item] = params.items ?? [];
        if (
          id !== "sub_org" ||
          params.items?.length !== 1 ||
          item?.id !== "si_org_seats" ||
          item.quantity === undefined ||
          params.proration_behavior !== "always_invoice"
        ) {
          throw new Error("Unexpected subscription seat update");
        }
        calls.push(`subscription:seats:${item.quantity}`);
        if (remoteErrors) throw new Error("Seat update unavailable");
        quantity = item.quantity;
      },
      list(params: Stripe.SubscriptionListParams) {
        if (params.customer === "cus_org_checkout") {
          calls.push("subscription:checkout-list");
          return Promise.resolve({ data: [] });
        }
        return (async function* () {
          if (params.customer !== "cus_org" || params.status !== "all" || params.limit !== 100) {
            throw new Error("Unexpected organization subscription list");
          }
          calls.push("subscription:list:first");
          yield { id: "sub_canceled", status: "canceled" };
          calls.push("subscription:list:next");
          yield { id: "sub_org", status: "active" };
        })();
      },
    },
    prices: {
      async retrieve(id: string) {
        if (id !== "price_monthly") throw new Error("Unexpected organization price");
        calls.push("price:read");
        return { id, recurring: { interval: "month" } };
      },
    },
    checkout: {
      sessions: {
        async create(params: Stripe.Checkout.SessionCreateParams) {
          if (params.customer !== "cus_org_checkout")
            throw new Error("Unexpected organization checkout");
          calls.push("checkout:create");
          return {
            id: "cs_org_checkout",
            url: "https://billing.fixture.test/org-checkout",
            items: params.line_items?.map((item) => ({
              price: item.price,
              quantity: item.quantity ?? null,
            })),
          };
        },
      },
    },
  } as unknown as Stripe;
  const auth = betterAuth({
    baseURL,
    secret: options.secret,
    logger: {
      level: "info",
      log(level, message) {
        if (
          typeof message === "string" &&
          (message.startsWith("Stripe customer ") ||
            message.startsWith("Synced organization name to Stripe:") ||
            message.startsWith("Failed to sync organization to Stripe:"))
        ) {
          nameSyncLogs.push({ level, message });
        } else if (
          typeof message === "string" &&
          message.startsWith("Failed to sync seats to Stripe:")
        ) {
          seatSyncLogs.push({ level, message });
        }
      },
    },
    database: memoryAdapter(data),
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    plugins: [
      organization(),
      stripe({
        stripeClient,
        stripeWebhookSecret: "whsec_compat_fixture",
        organization: {
          enabled: true,
          getCustomerCreateParams: async () => {
            calls.push("customer:parameters");
            return {
              name: "Callback name",
              description: "Callback description",
              metadata: {
                fallback: "callback-fallback",
                preferred: "callback-preferred",
                callbackOnly: "callback",
              },
            };
          },
          onCustomerCreate: async ({ stripeCustomer, organization: result }) => {
            if (result.name !== "Original" || result.stripeCustomerId !== stripeCustomer.id) {
              throw new Error("Invalid organization customer callback");
            }
            calls.push("customer:callback");
            throw new Error("Fixture customer callback rejected the first link");
          },
        },
        ...(organizationOnly
          ? {}
          : {
              subscription: {
                enabled: true as const,
                authorizeReference: async ({ referenceId, action }) =>
                  referenceId === organizationId && action === "upgrade-subscription",
                plans: (
                  [
                    ["Standard", "price_seat"],
                    ["Seat Only", "price_monthly"],
                    ["Empty Seat Price", ""],
                  ] as const
                ).map(([name, seatPriceId]) => ({
                  name,
                  priceId: "price_monthly",
                  seatPriceId,
                  prorationBehavior: "always_invoice" as const,
                })),
              },
            }),
      }),
    ],
  });
  async function post(path: string, body: unknown, cookie = "", status = 200) {
    const response = await auth.handler(
      new Request(new URL(`/api/auth/${path}`, baseURL), {
        method: "POST",
        headers: { origin: baseURL, "content-type": "application/json", cookie },
        body: JSON.stringify(body),
      }),
    );
    const result = await response.json();
    if (response.status !== status) {
      throw new Error(`${path}: ${response.status} ${JSON.stringify(result)}`);
    }
    return { result, response };
  }
  const signup = (name: string) =>
    post("sign-up/email", {
      name,
      email: `${name.toLowerCase()}@stripe-fixture.test`,
      password: "password123",
    });
  const owner = await signup("Owner");
  const target = await signup("Target");
  const cookie = owner.response.headers
    .getSetCookie()
    .map((entry) => entry.split(";")[0])
    .join("; ");
  const { result: created } = await post(
    "organization/create",
    { name: "Original", slug: "stripe" },
    cookie,
  );
  organizationId = created.id as string;
  const org = data.organization.find((row) => row.id === organizationId);
  if (!org) throw new Error("Fixture organization was not stored");
  if (checkoutScenario) {
    const request = {
      plan: "Standard",
      customerType: "organization",
      referenceId: organizationId,
      disableRedirect: true,
      seats: 4,
      successUrl: "/success",
      cancelUrl: "/cancel",
      metadata: {
        fallback: null,
        preferred: "checkout",
        onlyNull: null,
        organizationId: "ignored-id",
        customerType: "ignored-type",
      },
    };
    const { result: failed } = await post("subscription/upgrade", request, cookie, 400);
    const currentLink = () =>
      data.organization.find((row) => row.id === organizationId)?.stripeCustomerId ?? null;
    const linkAfterFailure = currentLink();
    const { result: checkout } = await post("subscription/upgrade", request, cookie);
    const { result: seatOnly } = await post(
      "subscription/upgrade",
      { ...request, plan: "Seat Only" },
      cookie,
    );
    const { result: withoutSeat } = await post(
      "subscription/upgrade",
      { ...request, plan: "Empty Seat Price" },
      cookie,
    );
    return Response.json({
      failed,
      linkAfterFailure,
      checkout,
      seatOnly,
      withoutSeat,
      linked: currentLink(),
      parameters: customerParameters,
      calls,
    });
  }
  org.stripeCustomerId = "cus_org";
  if (!organizationOnly) {
    data.subscription.push({
      id: "org-subscription",
      referenceId: organizationId,
      plan: "standard",
      status: "active",
      stripeCustomerId: "cus_org",
      stripeSubscriptionId: "sub_org",
      seats: 1,
    });
  }
  const { result: renamed } = await post(
    "organization/update",
    {
      organizationId,
      data: { name: "Renamed" },
    },
    cookie,
  );
  const added = await auth.api.addMember({
    body: { userId: target.result.user.id, organizationId, role: "member" },
  });
  const seatsAfterAdd = data.subscription[0]?.seats;
  await post("organization/remove-member", { organizationId, memberIdOrEmail: added.id }, cookie);
  const seatsAfterRemove = data.subscription[0]?.seats;
  const { result: blocked } = await post("organization/delete", { organizationId }, cookie, 400);
  return Response.json({
    name: renamed.name,
    nameSyncLogs,
    ...(remoteErrors ? { seatSyncLogs } : {}),
    seatsAfterAdd: seatsAfterAdd ?? null,
    seatsAfterRemove: seatsAfterRemove ?? null,
    blocked,
    organizationStillExists: data.organization.some((row) => row.id === organizationId),
    ...(organizationOnly
      ? { subscriptionRoutesPresent: "listActiveSubscriptions" in auth.api }
      : {}),
    calls,
  });
}
