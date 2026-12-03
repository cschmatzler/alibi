import "./adapter-probe-coverage.mjs";
import { writeFile } from "node:fs/promises";

import { getAuthTables } from "@better-auth/core/db";
import { createAdapterFactory } from "@better-auth/core/db/adapter";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { expect, test } from "vitest";

import { installAdapterCallbackObserver } from "./adapter-callbacks.ts";

const collectCallbacks =
  process.env.COMPAT_ASSURANCE_ADAPTER_CALLBACKS === "1"
    ? installAdapterCallbackObserver(() => expect.getState().assertionCalls)
    : undefined;
const {
  authFlowTestSuite,
  joinsTestSuite,
  normalTestSuite,
  numberIdTestSuite,
  testAdapter,
  uuidTestSuite,
} = await import("@better-auth/test-utils/adapter");

const endpoint = process.env.ALIBI_MEMORY_NATIVE_PROBE_URL;
const database = {};
const observations = { generated: 0, migrations: 0, suites: [], identity: null };
async function execute(method, input, serial = false) {
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ method, serial, input: encode(input) }),
  });
  if (!response.ok) throw Error(`Native memory fixture returned ${response.status}`);
  const result = await response.json();
  if ("Err" in result) throw Error(result.Err);
  return decode(result.Ok);
}
function codeUnits(text) {
  return Array.from({ length: text.length }, (_, index) => text.charCodeAt(index));
}
const dateIds = new WeakMap();
const dates = new Map();
let dateSequence = 0;
function dateId(date) {
  const known = dateIds.get(date);
  if (known !== undefined) return known;
  const id = ++dateSequence;
  dateIds.set(date, id);
  dates.set(id, date);
  return id;
}
function encode(input) {
  if (input === undefined) return { type: "undefined" };
  if (input === null) return { type: "null" };
  if (input instanceof Date)
    return { type: "date", value: { millis: input.getTime(), id: dateId(input) } };
  if (Array.isArray(input)) return { type: "array", value: input.map(encode) };
  switch (typeof input) {
    case "boolean":
      return { type: "boolean", value: input };
    case "number":
      return { type: "number", value: Object.is(input, -0) ? "-0" : input.toString() };
    case "string":
      return { type: "string", value: codeUnits(input) };
    case "object":
      return {
        type: "object",
        value: Object.entries(input).map(([key, value]) => [codeUnits(key), encode(value)]),
      };
    default:
      throw Error(`Unsupported fixture value ${typeof input}`);
  }
}
function decode({ type, value }) {
  switch (type) {
    case "undefined":
      return undefined;
    case "null":
      return null;
    case "boolean":
      return value;
    case "number":
      return value === "inf" ? Infinity : value === "-inf" ? -Infinity : Number(value);
    case "string":
      return String.fromCharCode(...value);
    case "date":
      return dates.get(value.id) ?? new Date(value.millis);
    case "array":
      return value.map(decode);
    case "object":
      return Object.fromEntries(
        value.map(([key, field]) => [String.fromCharCode(...key), decode(field)]),
      );
    default:
      throw Error(`Unsupported fixture type ${type}`);
  }
}

const initializeNative = (options) =>
  execute(
    "ensure",
    Object.values(getAuthTables(options)).map(({ modelName }) => modelName),
  );
const methods = [
  "create",
  "count",
  "findOne",
  "findMany",
  "update",
  "updateMany",
  "delete",
  "deleteMany",
  "consumeOne",
  "incrementOne",
];
const factory = createAdapterFactory({
  config: { adapterId: "memory", adapterName: "Memory Adapter", supportsArrays: true },
  adapter: ({ getFieldName, options }) => {
    const ready = initializeNative(options);
    const serial = options.advanced?.database?.generateId === "serial";
    return Object.fromEntries(
      methods.map((method) => [
        method,
        async (args) => {
          await ready;
          const model = args.modelKey ?? args.model;
          if (args.sortBy) {
            const field = getFieldName({ model, field: args.sortBy.field });
            args = { ...args, sortBy: { ...args.sortBy, field } };
          }
          if (args.select) {
            args = { ...args, select: args.select.map((field) => getFieldName({ model, field })) };
          }
          return execute(method, args, serial);
        },
      ]),
    );
  },
});

function initializeReference(options) {
  for (const { modelName } of Object.values(getAuthTables(options))) database[modelName] ??= [];
}
const initialize = endpoint ? initializeNative : initializeReference;
const adapter = endpoint
  ? factory
  : (options) => {
      initializeReference(options);
      return memoryAdapter(database)(options);
    };

// A fresh Date at the same instant is a different object, even though its contents match.
test("memory adapter Date comparisons preserve identity of returned values", async () => {
  const memory = adapter({});
  const instant = new Date("2033-06-07T08:09:10.123Z");
  const row = await memory.create({
    model: "user",
    forceAllowId: true,
    data: {
      id: "known-date-user",
      name: "Fixture",
      email: "fixture@example.test",
      emailVerified: true,
      createdAt: instant,
      updatedAt: instant,
    },
  });
  const find = (value) => memory.findOne({ model: "user", where: [{ field: "createdAt", value }] });
  const same = await find(row.createdAt);
  const different = await find(new Date(instant));
  expect(same?.id).toBe(row.id);
  expect(different).toBeNull();
  observations.identity = { same: same?.id === row.id, distinct: different === null };
  await memory.delete({ model: "user", where: [{ field: "id", value: row.id }] });
});

const suites = [
  normalTestSuite,
  joinsTestSuite,
  numberIdTestSuite,
  uuidTestSuite,
  authFlowTestSuite,
];
const runner = await testAdapter({
  adapter: () => adapter,
  runMigrations: (options) => {
    observations.migrations++;
    return initialize(options);
  },
  customIdGenerator: () => `fixture-${++observations.generated}`,
  tests: suites.map((createSuite) => {
    const verify = createSuite();
    return async (helpers) =>
      verify({
        ...helpers,
        onTestFinish: async (stats) => {
          observations.suites.push({
            name: stats.suiteName,
            cases: stats.testCount,
            migrations: stats.migrationCount,
            groups: stats.groupingStats.totalGroups,
          });
          return helpers.onTestFinish(stats);
        },
      });
  }),
  onFinish: () =>
    writeFile(
      process.env.ALIBI_ADAPTER_FIXTURE_RECEIPT,
      JSON.stringify({
        ...observations,
        ...(collectCallbacks && { adapterCallbacks: collectCallbacks() }),
      }),
    ),
});
runner.execute();
