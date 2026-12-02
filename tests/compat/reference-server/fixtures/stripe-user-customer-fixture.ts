import { memoryAdapter } from "@better-auth/memory-adapter";
import { stripe } from "@better-auth/stripe";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import type Stripe from "stripe";

const cases = ["fresh", "existing", "blocked", "refused"] as const;
const email = (name: string) => `${name}@stripe-fixture.test`;

export async function stripeUserCustomerFixture(options: BetterAuthOptions, baseURL: string) {
  const calls: string[] = [];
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
        return { data: name === "existing" ? [{ id: "cus_existing", email: email(name) }] : [] };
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
        return { id, email: email(id.slice(4)) };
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
    databaseHooks: {
      user: {
        create: {
          before: async (user) => {
            if (user.email === email("existing")) return { data: { emailVerified: true } };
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
      stripe({
        stripeClient: stripeClient as unknown as Stripe,
        stripeWebhookSecret: "whsec_compat_fixture",
        createCustomerOnSignUp: true,
        getCustomerCreateParams: async (user) => {
          calls.push(`parameters:${user.name}`);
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
    ],
  });
  const links: Record<string, string | null> = {};
  for (const name of cases) {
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
  return Response.json({ calls, links });
}
