import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";
import { EOA, message } from "../../../support/siwe-wallet";
import { identity, nonce, siweActor, verify } from "./helpers";

compatScenario(
  "SIWE in memory retains the wallet owner across chains and issues separate sessions",
  async (ctx) => {
    const reset = await ctx.rawRequest({ path: "/__test/siwe-memory/reset", method: "POST" });
    expect(reset.status).toBe(204);
    const first = siweActor(ctx, "first", "siwe-memory");
    const second = siweActor(ctx, "second", "siwe-memory");
    const firstMessage = message(await nonce(first));
    const original = identity.parse((await verify(first, firstMessage)).data);
    const linked = identity.parse(
      (await verify(second, message(await nonce(second), { chain: "16" }))).data,
    );
    const repeated = identity.parse((await verify(first, message(await nonce(first)))).data);
    expect(original.user).toMatchObject({ walletAddress: EOA, chainId: 1 });
    expect(linked.user).toEqual({ id: original.user.id, walletAddress: EOA, chainId: 16 });
    expect(repeated.user).toEqual(original.user);
    expect(new Set([original.token, linked.token, repeated.token]).size).toBe(3);

    const accounts = await first.client.listAccounts();
    expect(accounts.error).toBeNull();
    expect(accounts.data).toHaveLength(2);
    expect(accounts.data?.map(({ accountId, providerId }) => ({ accountId, providerId }))).toEqual([
      { accountId: `${EOA}:1`, providerId: "siwe" },
      { accountId: `${EOA}:16`, providerId: "siwe" },
    ]);
    const sessions = await first.client.listSessions();
    expect(sessions.error).toBeNull();
    expect(sessions.data?.map(({ token }) => token)).toEqual([
      original.token,
      linked.token,
      repeated.token,
    ]);
    const replay = await verify(first, firstMessage);
    expect(replay.error).toMatchObject({
      status: 401,
      code: "UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE",
    });
    return { original, linked, repeated, accounts, sessions, replay };
  },
  ["POST /siwe/nonce", "POST /siwe/verify"],
);
