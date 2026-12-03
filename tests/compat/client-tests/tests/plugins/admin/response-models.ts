import { expect } from "vitest";
import { z } from "zod";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";
import {
  committedFixtureUserByEmail,
  committedFixtureUserById,
} from "../../../support/fixture-auth-response";
import type { ScenarioContext } from "../../../support/scenario";

type Context = Pick<ScenarioContext, "baseURL">;
type Fetch = ReturnType<ScenarioContext["actor"]>["fetch"];
type Model = Parameters<typeof assertExactJsonModelPayload>[2];

export function exactAdminBody(expected: Model) {
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      expect(response.status).toBe(200);
      assertExactJsonModelPayload(response, await response.clone().json(), expected);
    },
  };
}

const wrappedUserWrites = new Set(["set-role", "ban-user", "unban-user"]);
const successfulWrites = new Set(["remove-user", "revoke-user-session", "revoke-user-sessions"]);

/** Add committed-state comparisons to the existing, authorized admin successes. */
export function adminResponseFetch(ctx: Context, send: Fetch): Fetch {
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input, ctx.baseURL);
    const operation = /\/api\/auth\/admin\/([^/]+)$/.exec(url.pathname)?.[1];
    const supported =
      operation === "create-user" ||
      operation === "update-user" ||
      operation === "get-user" ||
      operation === "set-user-password" ||
      (operation !== undefined &&
        (wrappedUserWrites.has(operation) || successfulWrites.has(operation)));
    if (!supported) return send(input, init);

    const method = init?.method ?? (input instanceof Request ? input.method : "GET");
    if (method !== (operation === "get-user" ? "GET" : "POST")) return send(input, init);
    const request =
      input instanceof Request && typeof init?.body !== "string" ? input.clone() : undefined;
    const response = await send(input, init);
    if (response.status !== 200) return response;

    let expected: Model;
    if (operation === "set-user-password") {
      expected = { status: true };
    } else if (successfulWrites.has(operation)) {
      expected = { success: true };
    } else if (operation === "get-user") {
      expected = await committedFixtureUserById(ctx, z.string().parse(url.searchParams.get("id")));
    } else {
      const body = z
        .record(z.string(), z.unknown())
        .parse(typeof init?.body === "string" ? JSON.parse(init.body) : await request?.json());
      if (operation === "create-user") {
        const email = z.string().parse(body.email).toLowerCase();
        expected = { user: await committedFixtureUserByEmail(ctx, email) };
      } else {
        const user = await committedFixtureUserById(ctx, z.string().parse(body.userId));
        expected = operation === "update-user" ? user : { user };
      }
    }
    await exactAdminBody(expected).onResponse({ response });
    return response;
  };
}
