import { memoryAdapter } from "@better-auth/memory-adapter";
import { betterAuth, type BetterAuthOptions } from "better-auth";

import {
  memoryRelationError,
  memoryRelationOperands,
  memoryRelationOperators,
} from "../../fixtures/memory-relations";

export function memoryAdapterFixture(options: BetterAuthOptions) {
  const makeProfile = (name: "memory-adapter" | "memory-adapter-serial") => {
    const basePath = `/__test/profiles/${name}/api/auth`;
    const auth = betterAuth({
      ...options,
      basePath,
      advanced: {
        ...options.advanced,
        database: {
          ...options.advanced?.database,
          ...(name === "memory-adapter-serial" ? { generateId: "serial" as const } : {}),
        },
      },
      database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
      plugins: [],
    });
    return { basePath, auth };
  };
  const defaults = makeProfile("memory-adapter");
  let serial = makeProfile("memory-adapter-serial");
  return (request: Request, pathname: string) => {
    if (request.method === "POST" && pathname === "/__test/memory-adapter/reset-serial") {
      serial = makeProfile("memory-adapter-serial");
      return new Response(null, { status: 204 });
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/serial-force") {
      return serialForceProbe(options);
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/custom-joins") {
      return customJoinsProbe();
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/custom-order") {
      return customOrderProbe();
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/custom-filters") {
      return customFilterProbe();
    }
    if (
      request.method === "GET" &&
      pathname === "/api/auth/__test/memory-adapter/custom-relations"
    ) {
      return memoryRelationsProbe();
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/custom-serial") {
      return customSerialProbe();
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/custom-model") {
      return customModelProbe();
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/debug") {
      return memoryDebugProbe();
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/membership") {
      return membershipProbe(options);
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/pagination") {
      return paginationProbe(options);
    }
    if (request.method === "GET" && pathname === "/api/auth/__test/memory-adapter/transactions") {
      return transactionProbe(options);
    }
    return [defaults, serial]
      .find(({ basePath }) => pathname.startsWith(`${basePath}/`))
      ?.auth.handler(request);
  };
}

async function memoryRelationsProbe() {
  const observations = [];
  for (const { label, value } of memoryRelationOperands) {
    const adapter = memoryAdapter({ widget: [{ id: label, tag: value }] })(widgetOptions(false));
    type Filter = NonNullable<Parameters<typeof adapter.findMany>[0]["where"]>[number];
    const row: Record<string, string> = { label };
    for (const operator of memoryRelationOperators) {
      let comparisons = "";
      for (const right of memoryRelationOperands) {
        try {
          const matches = await adapter.findMany({
            model: "widget",
            select: ["id"],
            where: [{ field: "tag", operator, value: right.value as Filter["value"] }],
          });
          comparisons += matches.length === 1 ? "1" : "0";
        } catch (error) {
          if (!(error instanceof TypeError) || error.message !== memoryRelationError) throw error;
          comparisons += "E";
        }
      }
      row[operator] = comparisons;
    }
    observations.push(row);
  }
  return Response.json(observations);
}

async function memoryDebugProbe() {
  const model = "widget";
  const options = {
    plugins: [
      {
        id: "debug-widget",
        schema: {
          widget: {
            fields: {
              count: { type: "number" },
              name: { type: "string" },
            },
          },
        },
      },
    ],
  } satisfies BetterAuthOptions;
  const adapter = memoryAdapter(
    { widget: [] },
    { debugLogs: { isRunningAdapterTests: true } },
  )(options);
  const { adapterTestDebugLogs: log } = adapter as typeof adapter & {
    adapterTestDebugLogs: { printDebugLogs(): void; resetDebugLogs(): void };
  };
  const where = [{ field: "id", value: "fixed" }];
  const entries: {
    operation: string;
    sequence: number;
    step: number;
    steps: number;
    action: string;
    fields: unknown;
  }[] = [];
  let firstSequence: number | undefined;
  const operation = async (execute: () => Promise<unknown>) => {
    await execute();
    const printed: unknown[] = [];
    const original = console.log;
    try {
      console.log = (...args) => {
        printed.push(...args);
      };
      log.printDebugLogs();
    } finally {
      console.log = original;
      log.resetDebugLogs();
    }
    const clean = (value: string) => value.replace(/\x1b\[[0-9;]*m/g, "");
    let sequence: string | undefined;
    for (let index = 0; index < printed.length; index++) {
      const raw = printed[index];
      if (typeof raw !== "string") continue;
      const stamp = /^\s*#(\d+) \[(\d+)\/(\d+)\]$/.exec(clean(raw));
      if (!stamp) continue;
      if (sequence !== undefined && sequence !== stamp[1])
        throw new Error("Mixed adapter operations");
      sequence = stamp[1];
      const message = printed[index + 1];
      const title = typeof message === "string" && /^(\w+)(?: \(([^)]+)\))?:$/.exec(clean(message));
      if (!title) throw new Error("Invalid memory adapter log message");
      firstSequence ??= Number(stamp[1]);
      entries.push({
        operation: title[1]!,
        sequence: Number(stamp[1]) - firstSequence,
        step: Number(stamp[2]),
        steps: Number(stamp[3]),
        action: title[2] ?? "",
        fields: structuredClone(printed[index + 2]),
      });
    }
  };

  await operation(() =>
    adapter.create({ model, data: { id: "fixed", name: "Fixture", count: 2 }, forceAllowId: true }),
  );
  await operation(() => adapter.findOne({ model, where, select: ["name"] }));
  await operation(() =>
    adapter.findMany({
      model,
      where,
      limit: 3,
      offset: 0,
      sortBy: { field: "count", direction: "desc" },
    }),
  );
  await memoryAdapter({ widget: [] })(options).count({ model });
  await operation(() => adapter.count({ model, where }));
  await operation(() => adapter.update({ model, where, update: { name: "Updated" } }));
  await operation(() => adapter.updateMany({ model, where, update: { count: 3 } }));
  await operation(() =>
    adapter.incrementOne({ model, where, increment: { count: 2 }, set: { name: "Counted" } }),
  );
  await operation(() => adapter.consumeOne({ model, where }));
  await operation(() => adapter.delete({ model, where }));
  await operation(() => adapter.deleteMany({ model, where }));
  await operation(() => adapter.findOne({ model, where }));
  await operation(() => adapter.update({ model, where: [], update: { name: "Unused" } }));
  await operation(() => adapter.delete({ model, where: [] }));

  return Response.json(entries);
}

async function serialForceProbe(options: BetterAuthOptions) {
  const auth = betterAuth({
    ...options,
    advanced: { ...options.advanced, database: { generateId: "serial" } },
    database: memoryAdapter({ user: [] }),
    plugins: [],
  });
  const { adapter } = await auth.$context;
  const forced = { id: "90", email: "force@example.test" };
  const first = await adapter.create<typeof forced, { id: string }>({
    model: "user",
    data: forced,
    forceAllowId: true,
  });
  const create = (email: string) =>
    adapter.create<{ email: string }, { id: string }>({
      model: "user",
      data: { email },
    });
  const second = await create("next@example.test");
  const byId = (id: string) => [{ field: "id", value: id }];
  await adapter.delete({ model: "user", where: byId(first.id) });
  const third = await create("after-delete@example.test");
  const fourth = await create("latest@example.test");
  const removed = (await adapter.findOne({ model: "user", where: byId(first.id) })) === null;
  const retained = (await adapter.findOne({ model: "user", where: byId(second.id) })) !== null;
  return Response.json({ ids: [first.id, second.id, third.id, fourth.id], removed, retained });
}

async function transactionProbe(options: BetterAuthOptions) {
  const auth = betterAuth({
    ...options,
    database: memoryAdapter({ user: [] }),
    plugins: [],
  });
  const { adapter } = await auth.$context;
  const create = (name: string, database: Pick<typeof adapter, "create"> = adapter) =>
    database.create<{ name: string; email: string }, { id: string }>({
      model: "user",
      data: { name, email: `${name}@example.test` },
    });
  const byId = (id: string) => [{ field: "id", value: id }];
  const get = (id: string) => adapter.findOne<{ name: string }>({ model: "user", where: byId(id) });
  const hasEmail = async (name: string) =>
    (await adapter.findOne({
      model: "user",
      where: [{ field: "email", value: `${name}@example.test` }],
    })) !== null;

  const target = await create("target");
  const sibling = await create("sibling");
  const remove = await create("remove");
  const { observed, pending, concurrent } = await adapter.transaction(async (tx) => {
    await tx.update({ model: "user", where: byId(target.id), update: { name: "committed" } });
    const pending = await create("pending", tx);
    await tx.delete({ model: "user", where: byId(remove.id) });
    const observed = {
      target: (await get(target.id))?.name,
      pending: (await get(pending.id)) !== null,
      removed: (await get(remove.id)) === null,
    };
    await adapter.update({
      model: "user",
      where: byId(sibling.id),
      update: { name: "concurrent" },
    });
    const concurrent = await create("concurrent");
    return { observed, pending, concurrent };
  });
  const committed = {
    target: (await get(target.id))?.name,
    sibling: (await get(sibling.id))?.name,
    pending: (await get(pending.id)) !== null,
    concurrent: (await get(concurrent.id)) !== null,
    removed: !(await hasEmail("remove")),
  };

  const rollback = new Error("fixture rollback");
  try {
    await adapter.transaction(async (tx) => {
      await tx.update({ model: "user", where: byId(target.id), update: { name: "discarded" } });
      await create("discarded", tx);
      await create("survivor");
      throw rollback;
    });
    throw new Error("memory transaction unexpectedly committed");
  } catch (error) {
    if (error !== rollback) throw error;
  }
  return Response.json({
    observed,
    committed,
    rolledBack: {
      target: (await get(target.id))?.name,
      discarded: await hasEmail("discarded"),
      survivor: await hasEmail("survivor"),
    },
  });
}

async function paginationProbe(options: BetterAuthOptions) {
  const database = { user: [] };
  const adapter = memoryAdapter(database)({
    ...options,
    advanced: {
      ...options.advanced,
      database: { ...options.advanced?.database, defaultFindManyLimit: 2 },
    },
  });
  const model = "user";
  for (const name of ["C", "A", "E", "B", "D"]) {
    await adapter.create({ model, data: { name, email: `${name.toLowerCase()}@example.test` } });
  }
  async function list(offset?: number, limit?: number, sorted = false) {
    const users = await adapter.findMany<{ name: string }>({
      model,
      offset,
      limit,
      sortBy: sorted ? { field: "name", direction: "asc" } : undefined,
    });
    return users.map(({ name }) => name);
  }
  return Response.json({
    total: await adapter.count({ model }),
    defaults: await list(),
    zero: await list(undefined, 0),
    fractions: await list(1.9, 2.9),
    negativeBoth: await list(-2.9, -1.1),
    negativeLimit: await list(1, -2),
    saturated: await list(-100, 100),
    infiniteOffset: await list(Infinity, 100),
    infiniteLimit: await list(-Infinity, -Infinity),
    sorted: await list(1, -1, true),
  });
}

async function membershipProbe(options: BetterAuthOptions) {
  const adapter = memoryAdapter({ user: [] })(options);
  const model = "user";
  const email = "one@example.test";
  const list = async (operator: "in" | "not_in", value: string | string[]) => {
    try {
      const rows = await adapter.findMany<{ name: string }>({
        model,
        where: [{ field: "email", operator, value }],
      });
      return { names: rows.map(({ name }) => name) };
    } catch (error) {
      if (!(error instanceof Error)) throw error;
      return { error: error.message };
    }
  };
  const emptyIn = await list("in", email);
  const emptyNotIn = await list("not_in", email);
  await adapter.create({ model, data: { name: "One", email } });
  return Response.json({
    emptyIn,
    emptyNotIn,
    scalarIn: await list("in", email),
    scalarNotIn: await list("not_in", email),
    arrayIn: await list("in", [email]),
    arrayNotIn: await list("not_in", [email]),
  });
}

export async function customModelProbe() {
  const model = "widget";
  const database: Record<string, Record<string, unknown>[]> = {};
  const adapter = memoryAdapter(database)(widgetOptions(false));
  const create = (id: string, name: string, count?: number) =>
    adapter.create({
      model,
      data: { id, name, ...(count === undefined ? {} : { count }) },
      forceAllowId: true,
    });
  const id = (value: string) => ({ field: "id", value, connector: "OR" as const });
  const list = () => adapter.findMany({ model });
  const increment = (target: string, delta: number, tag?: string, current = adapter) => {
    if (!current.incrementOne) throw new Error("Missing published incrementOne");
    return current.incrementOne({
      model,
      where: [id(target)],
      increment: { count: delta },
      ...(tag === undefined ? {} : { set: { tag } }),
    });
  };
  await create("1", "Alice", 5);
  await create("2", "Bob");
  await create("3", "Carol", 1);
  const emptyUpdate = await adapter.update({ model, where: [], update: { name: "Skipped" } });
  await adapter.delete({ model, where: [] });
  const afterEmpty = await list();
  const positive = await increment("1", 3);
  const negative = await increment("1", -2);
  const missingCounter = await increment("2", 7, "ready");
  const noMatch = await increment("missing", 10);
  const multipleCounters = await adapter.incrementOne?.({
    model,
    where: [id("2")],
    increment: { count: 0, spare: -2 },
  });
  await adapter.update({ model, where: [id("2")], update: { spare: 0 } });
  let rollback = false;
  try {
    await adapter.transaction(async (current) => {
      await increment("1", 100, "discarded", current);
      throw new Error("Synthetic rollback");
    });
  } catch (error) {
    if (!(error instanceof Error) || error.message !== "Synthetic rollback") throw error;
    rollback = true;
  }
  const afterRollback = await adapter.findOne({ model, where: [id("1")] });
  const emptyGroup = await adapter.updateMany({
    model,
    where: [{ field: "tag", value: "absent" }],
    update: { tag: "skipped" },
  });
  const grouped = await adapter.updateMany({
    model,
    where: [id("1"), id("2")],
    update: { tag: "grouped" },
  });
  const guarded = await adapter.incrementOne?.({
    model,
    where: [{ field: "tag", value: "grouped" }],
    increment: { count: 1 },
  });
  const all = await adapter.updateMany({ model, where: [], update: { tag: "everyone" } });
  const final = await list();
  const updated = await adapter.update({ model, where: [id("3")], update: { tag: "done" } });
  const consumed = await adapter.consumeOne?.({
    model,
    where: [{ field: "tag", value: "everyone" }],
  });
  const deleted = await adapter.deleteMany({ model, where: [id("3")] });
  const committed = await adapter.transaction((current) => increment("2", 2, "committed", current));
  return Response.json({
    emptyUpdate,
    afterEmpty,
    positive,
    negative,
    missingCounter,
    noMatch,
    multipleCounters,
    rollback,
    afterRollback,
    emptyGroup,
    grouped,
    guarded,
    all,
    final,
    updated,
    consumed,
    deleted,
    committed,
    remaining: await list(),
    sharedRemainder: database.widget,
  });
}

function widgetOptions(generateId: false | "serial"): BetterAuthOptions {
  return {
    advanced: { database: { generateId } },
    plugins: [
      {
        id: "widget",
        schema: {
          widget: {
            fields: {
              name: { type: "string", required: true },
              count: { type: "number", required: false },
              spare: { type: "number", required: false },
              tag: { type: "string", required: false },
              published: { type: "boolean", required: false },
              updatedAt: { type: "date", required: false },
            },
          },
        },
      },
    ],
  };
}

export async function customSerialProbe() {
  const database = { widget: [{ id: 90, name: "Seed" }] };
  const shared = memoryAdapter(database)(widgetOptions("serial"));
  const sibling = memoryAdapter(database)(widgetOptions("serial"));
  const model = "widget";
  const create = (name: string, database = shared, id?: string) =>
    database.create<{ name: string; id?: string }, { id: string }>({
      model,
      data: { name, ...(id === undefined ? {} : { id }) },
      forceAllowId: id !== undefined,
    });

  const forced = await create("Forced", shared, "900");
  await shared.delete({ model, where: [{ field: "id", value: forced.id }] });
  const afterDeletion = await create("After deletion");
  const staged = Promise.withResolvers<string>();
  const resume = Promise.withResolvers<void>();
  const first = shared.transaction(async (current) => {
    const row = await create("First transaction", current);
    staged.resolve(row.id);
    await resume.promise;
    return row.id;
  });
  let pendingVisible: boolean;
  let second: string;
  try {
    const pendingId = await Promise.race([staged.promise, first]);
    pendingVisible =
      (await sibling.findOne({ model, where: [{ field: "id", value: pendingId }] })) !== null;
    second = await sibling.transaction(
      async (current) => (await create("Second transaction", current)).id,
    );
  } finally {
    resume.resolve();
  }
  const firstId = await first;
  let rolledBackId;
  try {
    await shared.transaction(async (current) => {
      rolledBackId = (await create("Rolled back", current)).id;
      throw new Error("Synthetic rollback");
    });
  } catch (error) {
    if (!(error instanceof Error) || error.message !== "Synthetic rollback") throw error;
  }
  const next = await create("After rollback", sibling);
  return Response.json({
    forced: Number(forced.id),
    afterDeletion: Number(afterDeletion.id),
    pendingVisible,
    firstId: Number(firstId),
    secondId: Number(second),
    rolledBackId: Number(rolledBackId),
    next: Number(next.id),
    liveIds: database.widget.map(({ id }) => id),
  });
}

export async function customFilterProbe() {
  const model = "widget";
  const adapter = memoryAdapter({
    widget: [
      { id: "1", name: "Alice", count: 2, tag: "ready", published: null },
      { id: "2", name: "alice", count: 3 },
      { id: "3", name: "CAROL", count: 4, tag: null },
      { id: "4", name: "Ångström", count: 5, tag: "ready" },
      { id: "5", name: "İstanbul", count: 6 },
    ],
  })(widgetOptions(false));
  type Filter = NonNullable<Parameters<typeof adapter.findMany>[0]["where"]>[number];
  const query = async (...where: Filter[]) =>
    (await adapter.findMany<{ id: string }>({ model, where, select: ["id"] })).map(({ id }) => id);
  const name = (
    operator: Filter["operator"],
    value: Filter["value"],
    mode: Filter["mode"] = "insensitive",
  ): Filter => ({ field: "name", operator, value, mode });
  const count = (operator: Filter["operator"], value: Filter["value"]): Filter => ({
    field: "count",
    operator,
    value,
  });
  const error = async (clause: Filter) => {
    try {
      await query(clause);
      return null;
    } catch (reason) {
      if (reason instanceof Error) return reason.message;
      throw reason;
    }
  };
  return Response.json({
    sensitive: await query(name("eq", "alice", "sensitive")),
    equal: await query(name("eq", "ALICE")),
    different: await query(name("ne", "ALICE")),
    contains: await query(name("contains", "NGSTRÖ")),
    prefix: await query(name("starts_with", "i\u0307ST")),
    suffix: await query(name("ends_with", "rol")),
    optionalContains: await query({ field: "tag", operator: "contains", value: "ad" }),
    in: await query(name("in", ["ALICE", "carol"])),
    notIn: await query(name("not_in", ["ALICE", "carol"])),
    mixed: await query(name("in", ["alice", 2] as Filter["value"])),
    nullish: await query({ field: "tag", value: null }),
    presentTag: await query({ field: "tag", value: null, operator: "ne" }),
    strictGreater: await query(count("gt", 4)),
    inclusiveGreater: await query(count("gte", 4)),
    strictLess: await query(count("lt", 4)),
    inclusiveLess: await query(count("lte", 4)),
    nullComparison: await query(count("gt", null)),
    diagnostics: {
      numericContains: await error(count("contains", 2)),
      absentPrefix: await error({ field: "tag", operator: "starts_with", value: "read" }),
      nullSuffix: await error({ field: "published", operator: "ends_with", value: "true" }),
      numericPrefix: await error(count("starts_with", 2)),
      invalidOperand: await error(
        name("contains", { toString: 1 } as unknown as Filter["value"], "sensitive"),
      ),
    },
    orThenAnd: await query(
      name("eq", "ALICE"),
      { ...count("gte", 4), connector: "OR" },
      { field: "tag", value: "ready", connector: "AND" },
    ),
  });
}

export async function customOrderProbe() {
  const options = widgetOptions(false);
  const adapter = memoryAdapter({
    widget: [
      {
        id: "1",
        name: "z",
        count: 10,
        tag: "2",
        published: true,
        updatedAt: new Date("2026-01-03"),
      },
      {
        id: "2",
        name: "Á",
        count: 2,
        tag: false,
        published: false,
        updatedAt: new Date("2026-01-01"),
      },
      {
        id: "3",
        name: "a",
        count: -1,
        tag: 10,
        published: true,
        updatedAt: new Date("2026-01-02"),
      },
      { id: "4", name: "é", tag: null },
      { id: "5", name: "b" },
    ],
  })({
    ...options,
    advanced: { database: { ...options.advanced?.database, defaultFindManyLimit: 3 } },
  });
  const model = "widget";
  type Query = Parameters<typeof adapter.findMany>[0];
  const ids = async (query: Omit<Query, "model"> = {}) =>
    (await adapter.findMany<{ id: string }>({ model, ...query })).map(({ id }) => id);
  const sorted = (field: string, direction: "asc" | "desc" = "asc", limit = 5) =>
    ids({ sortBy: { field, direction }, limit });
  return Response.json({
    defaultLimit: await ids(),
    afterOffset: await ids({ offset: 2 }),
    omittedSortField: await ids({
      select: ["id"],
      sortBy: { field: "name", direction: "asc" },
      limit: 5,
    }),
    selectedSortField: await ids({
      select: ["id", "name"],
      sortBy: { field: "name", direction: "asc" },
      limit: 5,
    }),
    name: await sorted("name"),
    descendingName: await sorted("name", "desc"),
    count: await sorted("count"),
    published: await sorted("published"),
    dateOrder: await sorted("updatedAt"),
    mixed: await sorted("tag"),
    negativeSlices: await ids({ offset: -3.8, limit: -1.7 }),
    empty: await sorted("name", "asc", 0),
    slicedSort: await ids({ sortBy: { field: "name", direction: "asc" }, offset: -3, limit: 2 }),
    total: await adapter.count({ model }),
    filteredTotal: await adapter.count({ model, where: [{ field: "published", value: true }] }),
    first: await adapter.findOne({
      model,
      where: [{ field: "published", value: true }],
      select: ["name"],
    }),
    missing: await adapter.findOne({
      model,
      where: [{ field: "id", value: "absent" }],
      select: ["name"],
    }),
  });
}

export async function customJoinsProbe() {
  const options = {
    user: { modelName: "account" },
    account: { modelName: "identity" },
    advanced: { database: { joins: true, defaultFindManyLimit: 2 } },
  } satisfies BetterAuthOptions;
  const users = [
    { id: "ada", email: "ada@example.test" },
    { id: "grace", email: "grace@example.test" },
    { id: "empty", email: "empty@example.test" },
  ];
  const database = {
    account: users,
    identity: [],
    session: [
      { id: "01", userId: "ada", token: "first" },
      { id: "01", userId: "ada", token: "duplicate" },
      { id: "02", userId: "ada", token: "second" },
      { id: "03", userId: "ada", token: "third" },
      { id: "04", userId: "grace", token: "other" },
      { id: "05", userId: "absent", token: "orphan" },
    ],
  };
  const adapter = memoryAdapter(database)(options);
  const fallbackOptions = {
    ...options,
    advanced: { database: { ...options.advanced.database, joins: false } },
  };
  const fallback = memoryAdapter(database)(fallbackOptions);
  const owner = (token: string) =>
    adapter.findOne<{ token: string; userId: string; user: { email: string } | null }>({
      model: "session",
      where: [{ field: "token", value: token }],
      select: ["token"],
      join: { user: true },
    });
  const first = await owner("first");
  const orphan = await owner("orphan");
  const many = async (store: typeof adapter, limit?: number) => {
    const rows = await store.findMany<{ id: string; session: { token: string }[] }>({
      model: "user",
      select: ["id"],
      sortBy: { field: "id", direction: "asc" },
      limit: 5,
      join: { session: limit === undefined ? true : { limit } },
    });
    return rows.map(({ id, session }) => ({ id, tokens: session.map(({ token }) => token) }));
  };

  const missingTable = memoryAdapter({ account: users })(options);
  const fallbackMissing = memoryAdapter({ account: users })(fallbackOptions);
  const missing = (store: typeof adapter, id: string, limit?: number) =>
    store.findMany({
      model: "user",
      where: [{ field: "id", value: id }],
      join: { session: true },
      limit,
    });
  let missingJoinError: string | null = null;
  try {
    await missing(missingTable, "ada");
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    missingJoinError = error.message;
  }
  return Response.json({
    owner: first && { email: first.user?.email, projection: Object.keys(first).sort() },
    orphan: orphan?.user,
    absentSession: await owner("absent"),
    defaultLimit: await many(adapter),
    single: await many(adapter, 1),
    fractional: await many(adapter, 1.2),
    zero: await many(adapter, 0),
    fallback: {
      defaultLimit: await many(fallback),
      fractional: await many(fallback, 1.2),
      negative: await many(fallback, -1.2),
      nan: await many(fallback, NaN),
      infinite: await many(fallback, Infinity),
      skippedJoin: await missing(fallbackMissing, "ada", 0),
    },
    missingJoinError,
    emptyJoin: await missing(missingTable, "absent"),
  });
}
