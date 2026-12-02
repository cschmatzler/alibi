import { expect } from "vitest";

import {
  memoryRelationError,
  memoryRelationOperands,
  memoryRelationOperators,
} from "../../../../fixtures/memory-relations";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "all four memory predicates match JavaScript coercion across mixed operand types",
  async (ctx) => {
    const nativeOperators: Record<
      (typeof memoryRelationOperators)[number],
      (a: number, b: number) => boolean
    > = {
      lt: (a, b) => a < b,
      lte: (a, b) => a <= b,
      gt: (a, b) => a > b,
      gte: (a, b) => a >= b,
    };
    const expected = memoryRelationOperands.map(({ label, value }) => {
      const row: Record<string, string> = { label };
      for (const operator of memoryRelationOperators) {
        row[operator] = memoryRelationOperands
          .map((right) => {
            if (right.value === null || right.value === undefined) return "0";
            try {
              return nativeOperators[operator](value as number, right.value as number) ? "1" : "0";
            } catch (error) {
              if (!(error instanceof TypeError) || error.message !== memoryRelationError)
                throw error;
              return "E";
            }
          })
          .join("");
      }
      return row;
    });
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/custom-relations`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("application/json");
      return response;
    });
  },
);

compatScenario("memory adapter diagnostics preserve operation steps and payloads", async (ctx) => {
  const model = "widget";
  const where = [
    { operator: "eq", connector: "AND", field: "id", value: "fixed", mode: "sensitive" },
  ];
  const created = { id: "fixed", name: "Fixture", count: 2 };
  const updated = { ...created, name: "Updated" };
  const incremented = { ...created, name: "Counted", count: 5 };
  type Json = Parameters<typeof assertExactJsonModel>[0];
  let nextSequence = 0;
  const steps = (operation: string, records: [string, Record<string, Json>][]) => {
    if (operation === "count") nextSequence++;
    const sequence = nextSequence++;
    return records.map(([action, fields], index) => ({
      operation,
      sequence,
      action,
      step: index + 1,
      steps: records.length,
      fields: { model, ...fields },
    }));
  };
  const expected = [
    ...steps("create", [
      ["Unsafe Input", { data: created }],
      ["Parsed Input", { data: created }],
      ["DB Result", { res: created }],
      ["Parsed Result", { data: created }],
    ]),
    ...steps("findOne", [
      ["", { where, select: ["name"] }],
      ["DB Result", { data: { name: "Fixture" } }],
      ["Parsed Result", { data: { name: "Fixture" } }],
    ]),
    ...steps("findMany", [
      ["", { where, limit: 3, offset: 0, sortBy: { field: "count", direction: "desc" } }],
      ["DB Result", { data: [created] }],
      ["Parsed Result", { data: [created] }],
    ]),
    ...steps("count", [
      ["", { where }],
      ["", { data: 1 }],
    ]),
    ...steps("update", [
      ["Unsafe Input", { data: { name: "Updated" } }],
      ["Parsed Input", { data: { name: "Updated" } }],
      ["DB Result", { data: updated }],
      ["Parsed Result", { data: updated }],
    ]),
    ...steps("updateMany", [
      ["Unsafe Input", { data: { count: 3 } }],
      ["Parsed Input", { data: { count: 3 } }],
      ["DB Result", { data: 1 }],
      ["Parsed Result", { data: 1 }],
    ]),
    ...steps("incrementOne", [
      ["IncrementOne", { where, increment: { count: 2 }, set: { name: "Counted" } }],
      ["DB Result", { data: incremented }],
      ["Parsed Result", { data: incremented }],
    ]),
    ...steps("consumeOne", [
      ["ConsumeOne", { where }],
      ["DB Result", { data: incremented }],
      ["Parsed Result", { data: incremented }],
    ]),
    ...steps("delete", [
      ["", { where }],
      ["DB Result", {}],
    ]),
    ...steps("deleteMany", [
      ["DeleteMany", { where }],
      ["DB Result", { data: 0 }],
    ]),
    ...steps("findOne", [
      ["", { where }],
      ["DB Result", { data: null }],
      ["Parsed Result", { data: null }],
    ]),
  ];
  // A missed update increments the adapter sequence without emitting logs.
  nextSequence++;
  expected.push(
    ...steps("delete", [
      ["", { where: [] }],
      ["DB Result", {}],
    ]),
  );
  return assertExactJsonModel(expected, async () => {
    const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/debug`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    return response;
  });
});

compatScenario(
  "the memory adapter retains, lists, and revokes server-side sessions",
  async (ctx) => {
    const profile = "memory-adapter";
    const owner = ctx.actor("owner", profile).client;
    const second = ctx.actor("second", profile).client;
    const stranger = ctx.actor("stranger", profile).client;
    const email = ctx.uniqueEmail("memory-adapter");
    const password = "password123";
    const signup = await owner.signUp.email({ email, password, name: "Memory Owner" });
    expect(signup.error).toBeNull();
    const signIn = await second.signIn.email({ email, password });
    expect(signIn.error).toBeNull();
    const strangerSignup = await stranger.signUp.email({
      email: ctx.uniqueEmail("memory-other"),
      password,
      name: "Other",
    });
    expect(strangerSignup.error).toBeNull();
    expect(signIn.data?.token).not.toBe(signup.data?.token);
    const identifier = /^[0-9A-Za-z]{32}$/;
    expect(signup.data?.user.id).toMatch(identifier);
    const accounts = await owner.listAccounts();
    expect(accounts.error).toBeNull();
    expect(accounts.data).toHaveLength(1);
    expect(accounts.data?.[0]?.id).toMatch(identifier);
    expect(accounts.data?.[0]?.accountId).toBe(signup.data?.user.id);

    const before = await owner.listSessions();
    expect(before.error).toBeNull();
    expect(before.data?.every(({ id }) => identifier.test(id))).toBe(true);
    expect(new Set(before.data?.map((session) => session.token))).toEqual(
      new Set([signup.data?.token, signIn.data?.token]),
    );
    expect((await stranger.listSessions()).data?.map((session) => session.token)).toEqual([
      strangerSignup.data?.token,
    ]);
    const revoked = await owner.revokeSession({ token: signIn.data!.token! });
    expect(revoked.error).toBeNull();
    expect((await second.getSession()).data).toBeNull();
    const after = await owner.listSessions();
    expect(after.data?.map((session) => session.token)).toEqual([signup.data?.token]);
    const signedOut = await owner.signOut();
    expect(signedOut.error).toBeNull();
    expect((await owner.getSession()).data).toBeNull();
    expect((await stranger.getSession()).data?.user.email).toBe(strangerSignup.data?.user.email);
    return { before, after, accounts, revoked, signedOut };
  },
);

compatScenario(
  "the memory adapter keeps separate monotonic serial IDs for core models",
  async (ctx) => {
    const reset = await ctx.rawRequest({
      method: "POST",
      path: "/__test/memory-adapter/reset-serial",
    });
    expect(reset.status).toBe(204);
    const profile = "memory-adapter-serial";
    const owner = ctx.actor("owner", profile).client;
    const next = ctx.actor("next", profile).client;
    const email = ctx.uniqueEmail("memory-serial");
    const password = "password123";
    const signup = await owner.signUp.email({ email, password, name: "Serial Owner" });
    expect(signup.error).toBeNull();
    const accounts = await owner.listAccounts();
    const before = await owner.getSession();
    expect(accounts.error).toBeNull();
    expect(accounts.data).toHaveLength(1);
    expect(before.error).toBeNull();
    expect(accounts.data![0]!.accountId).toBe(signup.data!.user.id);
    expect(before.data!.session.userId).toBe(signup.data!.user.id);
    expect(before.data!.session.token).toBe(signup.data!.token);
    for (const id of [signup.data!.user.id, accounts.data![0]!.id, before.data!.session.id]) {
      expect(id).toBe("1");
    }
    const signedOut = await owner.signOut();
    expect(signedOut.error).toBeNull();
    expect((await owner.getSession()).data).toBeNull();
    const signedIn = await owner.signIn.email({ email, password });
    expect(signedIn.error).toBeNull();
    const after = await owner.getSession();
    expect(after.error).toBeNull();
    expect(after.data!.session.id).toBe(String(Number(before.data!.session.id) + 1));
    expect(after.data!.user.id).toBe(signup.data!.user.id);
    const nextSignup = await next.signUp.email({
      email: ctx.uniqueEmail("memory-serial-next"),
      password,
      name: "Next Owner",
    });
    expect(nextSignup.error).toBeNull();
    const nextAccounts = await next.listAccounts();
    expect(nextAccounts.error).toBeNull();
    expect(nextSignup.data!.user.id).toBe(String(Number(signup.data!.user.id) + 1));
    expect(nextAccounts.data![0]!.id).toBe(String(Number(accounts.data![0]!.id) + 1));
    return { signup, accounts, before, signedOut, signedIn, after, nextSignup, nextAccounts };
  },
);

compatScenario("serial memory IDs replace forced IDs and survive row deletion", async (ctx) => {
  return assertExactJsonModel(
    { ids: ["1", "2", "3", "4"], removed: true, retained: true },
    async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/serial-force`);
      expect(response.status).toBe(200);
      return response;
    },
  );
});

compatScenario(
  "memory transactions keep concurrent writes through commit and rollback",
  async (ctx) => {
    return assertExactJsonModel(
      {
        observed: { target: "target", pending: false, removed: false },
        committed: {
          target: "committed",
          sibling: "concurrent",
          pending: true,
          concurrent: true,
          removed: true,
        },
        rolledBack: { target: "committed", discarded: false, survivor: true },
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/transactions`);
        expect(response.status).toBe(200);
        return response;
      },
    );
  },
);

compatScenario("memory user listing applies JavaScript pagination after sorting", async (ctx) => {
  const expected = {
    total: 5,
    defaults: ["C", "A"],
    zero: [],
    fractions: ["A", "E"],
    negativeBoth: ["B"],
    negativeLimit: ["A", "E"],
    saturated: ["C", "A", "E", "B", "D"],
    infiniteOffset: [],
    infiniteLimit: [],
    sorted: ["B", "C", "D"],
  };
  return assertExactJsonModel(expected, async () => {
    const response = await ctx
      .actor()
      .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/pagination`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
    return response;
  });
});

compatScenario(
  "memory user membership predicates validate scalar operands before listing",
  async (ctx) => {
    const invalid = { error: "Value must be an array" };
    const empty = { names: [] };
    return assertExactJsonModel(
      {
        emptyIn: invalid,
        emptyNotIn: empty,
        scalarIn: invalid,
        scalarNotIn: invalid,
        arrayIn: { names: ["One"] },
        arrayNotIn: empty,
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/membership`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
  },
);

compatScenario(
  "memory custom models support guarded updates, counters, and rollback",
  async (ctx) => {
    const alice = { id: "1", name: "Alice", count: 5 };
    const bob = { id: "2", name: "Bob" };
    const carol = { id: "3", name: "Carol", count: 1 };
    const committed = { ...bob, count: 9, spare: 0, tag: "committed" };
    const expected = {
      emptyUpdate: null,
      afterEmpty: [alice, bob, carol],
      positive: { ...alice, count: 8 },
      negative: { ...alice, count: 6 },
      missingCounter: { ...bob, count: 7, tag: "ready" },
      noMatch: null,
      multipleCounters: { ...bob, count: 7, spare: -2, tag: "ready" },
      rollback: true,
      afterRollback: { ...alice, count: 6 },
      emptyGroup: 0,
      grouped: 2,
      guarded: { ...alice, count: 7, tag: "grouped" },
      all: 3,
      final: [
        { ...alice, count: 7, tag: "everyone" },
        { ...bob, count: 7, spare: 0, tag: "everyone" },
        { ...carol, tag: "everyone" },
      ],
      updated: { ...carol, tag: "done" },
      consumed: { ...alice, count: 7, tag: "everyone" },
      deleted: 1,
      committed,
      remaining: [committed],
      sharedRemainder: [committed],
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/custom-model`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
);

compatScenario(
  "memory custom models share serial reservations across adapters and transactions",
  async (ctx) => {
    const expected = {
      forced: 91,
      afterDeletion: 92,
      pendingVisible: false,
      firstId: 93,
      secondId: 94,
      rolledBackId: 95,
      next: 96,
      liveIds: [90, 92, 94, 93, 96],
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/custom-serial`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
);

compatScenario(
  "memory custom model filters retain case folding and native predicate semantics",
  async (ctx) => {
    const expected = {
      sensitive: ["2"],
      equal: ["1", "2"],
      different: ["3", "4", "5"],
      contains: ["4"],
      prefix: ["5"],
      suffix: ["3"],
      optionalContains: ["1", "4"],
      in: ["1", "2", "3"],
      notIn: ["4", "5"],
      mixed: ["2"],
      nullish: ["2", "3", "5"],
      presentTag: ["1", "4"],
      strictGreater: ["4", "5"],
      inclusiveGreater: ["3", "4", "5"],
      strictLess: ["1", "2"],
      inclusiveLess: ["1", "2", "3"],
      nullComparison: [],
      diagnostics: {
        numericContains: "record[field]?.includes is not a function",
        absentPrefix: "Cannot read properties of undefined (reading 'startsWith')",
        nullSuffix: "Cannot read properties of null (reading 'endsWith')",
        numericPrefix: "record[field].startsWith is not a function",
        invalidOperand: "Cannot convert object to primitive value",
      },
      orThenAnd: ["1", "4"],
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/custom-filters`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
);

compatScenario("memory custom model projections precede sorting and pagination", async (ctx) => {
  const expected = {
    defaultLimit: ["1", "2", "3"],
    afterOffset: ["3", "4", "5"],
    omittedSortField: ["1", "2", "3", "4", "5"],
    selectedSortField: ["3", "2", "5", "4", "1"],
    name: ["3", "2", "5", "4", "1"],
    descendingName: ["1", "4", "5", "2", "3"],
    count: ["4", "5", "3", "2", "1"],
    published: ["4", "5", "2", "1", "3"],
    dateOrder: ["4", "5", "2", "3", "1"],
    mixed: ["4", "5", "3", "1", "2"],
    negativeSlices: ["3", "4"],
    empty: [],
    slicedSort: ["5", "4"],
    total: 5,
    filteredTotal: 2,
    first: { name: "z" },
    missing: null,
  };
  return assertExactJsonModel(expected, async () => {
    const response = await ctx
      .actor()
      .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/custom-order`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
    return response;
  });
});

compatScenario(
  "memory joins preserve renamed models, projections, and relation limits",
  async (ctx) => {
    const members = (firstTokens: string[], otherTokens: string[]) => [
      { id: "ada", tokens: firstTokens },
      { id: "empty", tokens: [] },
      { id: "grace", tokens: otherTokens },
    ];
    const expected = {
      owner: { email: "ada@example.test", projection: ["token", "user", "userId"] },
      orphan: null,
      absentSession: null,
      defaultLimit: members(["first", "second"], ["other"]),
      single: members(["first"], ["other"]),
      fractional: members(["first", "second"], ["other"]),
      zero: members([], []),
      fallback: {
        defaultLimit: members(["first", "duplicate"], ["other"]),
        fractional: members(["first"], ["other"]),
        negative: members(["first", "duplicate", "second"], []),
        nan: members([], []),
        infinite: members(["first", "duplicate", "second", "third"], ["other"]),
        skippedJoin: [],
      },
      missingJoinError: "JoinOption model session not found",
      emptyJoin: [],
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/memory-adapter/custom-joins`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
);
