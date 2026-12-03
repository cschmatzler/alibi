import { memoryAdapter } from "@better-auth/memory-adapter";
import { stripe } from "@better-auth/stripe";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { organization } from "better-auth/plugins";
import type Stripe from "stripe";

const cases = [
  "fresh",
  "existing",
  "blocked",
  "refused",
  "unverified",
  "foreign",
  "malformed",
  "null",
  "parameter-error",
  "deleted",
] as const;
const email = (name: string) => `${name}@stripe-fixture.test`;

type OrganizationOrder = "before" | "after" | "missing";

async function observeCustomers(
  options: BetterAuthOptions,
  baseURL: string,
  names: readonly string[],
  organizationOrder?: OrganizationOrder,
) {
  const calls: string[] = [];
  const logs: { level: string; message: string }[] = [];
  const data = {
    user: [] as { email: string; stripeCustomerId?: string }[],
    session: [],
    account: [],
    verification: [],
  };
  const stripeClient = {
    customers: {
      async search(input: Stripe.CustomerSearchParams) {
        const name = cases.find((name) => input.query.includes(email(name)));
        if (!name) throw new Error("Unexpected Stripe customer search");
        calls.push(`search:${name}`);
        if (name === "malformed") return {};
        if (name === "null") return { data: [null] };
        if (name === "foreign") {
          return {
            data: [
              { id: "cus_other_owner", email: email(name), metadata: { userId: "another-user" } },
            ],
          };
        }
        if (name === "existing" || name === "unverified") {
          return {
            data: [
              { id: name === "existing" ? "cus_existing" : "cus_previous", email: email(name) },
            ],
          };
        }
        return { data: [] };
      },
      async *list(input: Stripe.CustomerListParams) {
        if (input.email !== email("malformed") || input.limit !== 100) {
          throw new Error("Unexpected Stripe customer list");
        }
        calls.push("list:malformed:first");
        yield { id: "cus_organization", metadata: { customerType: "organization" } };
        calls.push("list:malformed:cus_organization");
        yield { id: "cus_malformed", email: email("malformed") };
      },
      async create(input: Stripe.CustomerCreateParams) {
        const name = input.name;
        if (
          !name ||
          input.email !== email(name) ||
          input.description !== "callback default" ||
          input.metadata?.customerType !== "user" ||
          !input.metadata.userId ||
          input.metadata.userId === "ignored"
        ) {
          throw new Error("Invalid Stripe customer creation parameters");
        }
        calls.push(`create:${name}`);
        return { id: `cus_${name}`, email: email(name) };
      },
      async retrieve(id: string) {
        calls.push(`retrieve:${id}`);
        return id === "cus_deleted" ? { id, deleted: true } : { id, email: email(id.slice(4)) };
      },
    },
  };
  const linkedId = (user: object) => (user as { stripeCustomerId?: string }).stripeCustomerId;
  const auth = betterAuth({
    ...options,
    baseURL,
    basePath: "/api/auth",
    database: memoryAdapter(data),
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    logger: {
      level: "warn",
      log(level, message) {
        if (
          message === "Organization plugin not found" ||
          message === "Stripe customers.search failed, falling back to customers.list" ||
          message === "Stripe customer cus_deleted was deleted, cannot update email"
        )
          logs.push({ level, message });
      },
    },
    databaseHooks: {
      user: {
        create: {
          before: async (user) => {
            if (["existing", "foreign", "malformed"].some((name) => user.email === email(name))) {
              return { data: { emailVerified: true } };
            }
          },
        },
        update: {
          before: async (patch) => {
            const id = linkedId(patch);
            if (id) calls.push(`before:${id}`);
            if (id === "cus_blocked") throw new Error("Fixture blocks the user update");
          },
          after: async (user) => {
            const id = linkedId(user);
            if (id) calls.push(`after:${id}`);
          },
        },
      },
    },
    plugins: [
      ...(organizationOrder === "before" ? [organization()] : []),
      stripe({
        stripeClient: stripeClient as unknown as Stripe,
        stripeWebhookSecret: "whsec_compat_fixture",
        createCustomerOnSignUp: true,
        organization: { enabled: organizationOrder !== undefined },
        getCustomerCreateParams: async (user) => {
          calls.push(`parameters:${user.name}`);
          if (user.name === "parameter-error")
            throw new Error("Fixture rejects creation parameters");
          return {
            name: "ignored",
            email: "ignored",
            description: "callback default",
            metadata: { userId: "ignored", customerType: "organization" },
          };
        },
        onCustomerCreate: async ({ stripeCustomer, user }) => {
          const id = stripeCustomer.id;
          if (linkedId(user) !== id || user.name !== id.slice(4)) {
            throw new Error("Invalid Stripe user callback data");
          }
          calls.push(`ready:${id}`);
          if (id === "cus_refused") throw new Error("Fixture rejects the ready callback");
        },
      }),
      ...(organizationOrder === "after" ? [organization()] : []),
    ],
  });
  const links: Record<string, string | null> = {};
  for (const name of names) {
    const response = await auth.handler(
      new Request(new URL("/api/auth/sign-up/email", baseURL), {
        method: "POST",
        headers: { origin: baseURL, "content-type": "application/json" },
        body: JSON.stringify({ name, email: email(name), password: "password123" }),
      }),
    );
    if (response.status !== 200)
      throw new Error(`Stripe fixture signup failed: ${response.status}`);
    const user = data.user.find((user) => user.email === email(name));
    if (!user) throw new Error("Fixture user was not stored");
    links[name] = user.stripeCustomerId ?? null;
  }
  return { calls, links, logs };
}

export async function stripeUserCustomerFixture(options: BetterAuthOptions, baseURL: string) {
  const customers = await observeCustomers(options, baseURL, cases);
  const organizations = Object.fromEntries(
    await Promise.all(
      (["before", "after", "missing"] as const).map(async (order) => [
        order,
        await observeCustomers(options, baseURL, ["fresh"], order),
      ]),
    ),
  );
  return Response.json({ ...customers, organizations });
}
