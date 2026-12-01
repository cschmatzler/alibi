import { memoryAdapter } from "@better-auth/memory-adapter";
import { stripe } from "@better-auth/stripe";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { organization } from "better-auth/plugins";
import type Stripe from "stripe";

export async function stripeOrganizationFixture(options: BetterAuthOptions, baseURL: string) {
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
  let quantity = 1;
  const stripeClient = {
    customers: {
      async retrieve(id: string) {
        if (id !== "cus_org") throw new Error("Unexpected organization customer");
        calls.push("customer:read");
        return { id, name: "Original" };
      },
      async update(id: string, params: Stripe.CustomerUpdateParams) {
        if (id !== "cus_org" || params.name !== "Renamed") {
          throw new Error("Unexpected organization customer update");
        }
        calls.push("customer:rename");
      },
    },
    subscriptions: {
      async retrieve(id: string) {
        if (id !== "sub_org") throw new Error("Unexpected organization subscription");
        calls.push("subscription:read");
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
        quantity = item.quantity;
        calls.push(`subscription:seats:${quantity}`);
      },
      async *list(params: Stripe.SubscriptionListParams) {
        if (params.customer !== "cus_org" || params.status !== "all" || params.limit !== 100) {
          throw new Error("Unexpected organization subscription list");
        }
        calls.push("subscription:list:first");
        yield { id: "sub_canceled", status: "canceled" };
        calls.push("subscription:list:next");
        yield { id: "sub_org", status: "active" };
      },
    },
  } as unknown as Stripe;
  const auth = betterAuth({
    baseURL,
    secret: options.secret,
    database: memoryAdapter(data),
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    plugins: [
      organization(),
      stripe({
        stripeClient,
        stripeWebhookSecret: "whsec_compat_fixture",
        organization: { enabled: true },
        subscription: {
          enabled: true,
          plans: [
            {
              name: "Standard",
              priceId: "price_monthly",
              seatPriceId: "price_seat",
              prorationBehavior: "always_invoice",
            },
          ],
        },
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
  const organizationId = created.id as string;
  const org = data.organization.find((row) => row.id === organizationId);
  if (!org) throw new Error("Fixture organization was not stored");
  org.stripeCustomerId = "cus_org";
  data.subscription.push({
    id: "org-subscription",
    referenceId: organizationId,
    plan: "standard",
    status: "active",
    stripeCustomerId: "cus_org",
    stripeSubscriptionId: "sub_org",
    seats: 1,
  });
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
    seatsAfterAdd,
    seatsAfterRemove,
    blocked,
    organizationStillExists: data.organization.some((row) => row.id === organizationId),
    calls,
  });
}
