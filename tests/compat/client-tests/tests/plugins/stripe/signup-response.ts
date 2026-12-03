import { expect } from "vitest";
import { z } from "zod";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";

const signupState = z.object({
  tokens: z.tuple([z.string()]),
  user: z.object({
    id: z.string(),
    name: z.string(),
    email: z.string(),
    emailVerified: z.boolean(),
    image: z.string().nullish(),
    createdAt: z.string(),
    updatedAt: z.string(),
  }),
});

export function exactStripeSignup(baseURL: string, email: string) {
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      expect(response.status).toBe(200);
      const url = new URL("/__test/stripe-subscription-signup-state", baseURL);
      url.searchParams.set("email", email);
      const stored = await fetch(url);
      expect(stored.status).toBe(200);
      const {
        user,
        tokens: [token],
      } = signupState.parse(await stored.json());
      expect(user.email).toBe(email);
      const { image, ...profile } = user;
      assertExactJsonModelPayload(response, await response.clone().json(), {
        user: { ...profile, ...(image != null && { image }) },
        token,
      });
    },
  };
}
