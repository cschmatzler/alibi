import { redactSecondaryStorageErrors } from "@better-auth/core/db/internal";
import { redisStorage } from "@better-auth/redis-storage";
import { Redis } from "ioredis";

import diagnostics from "../../fixtures/secondary-storage-diagnostics.json" with { type: "json" };

export async function secondaryStorageDiagnosticsFixture() {
  const observations: Record<string, string> = {};
  for (const { name, operation, key, value, diagnostic } of diagnostics) {
    const reject = async (..._args: unknown[]) => {
      throw new Error(diagnostic);
    };
    const storage = redactSecondaryStorageErrors({
      get: reject,
      getAndDelete: reject,
      increment: reject,
      set: reject,
      delete: reject,
    });
    const calls: Record<string, () => Promise<never>> = {
      get: () => storage.get(key),
      getAndDelete: () => storage.getAndDelete(key),
      increment: () => storage.increment(key, 60),
      set: () => storage.set(key, value, 60),
      delete: () => storage.delete(key),
    };
    const call = calls[operation];
    if (!call) throw new Error(`Unknown secondary storage fixture operation: ${operation}`);
    const error: unknown = await call().catch((error: unknown) => error);
    if (!(error instanceof Error))
      throw new Error("Secondary storage fixture did not reject with an Error");
    observations[name] = error.message;
  }
  return Response.json(observations);
}

function counter(info: string, label: string) {
  const field = info.split("\r\n").find((line) => line.startsWith(label));
  return field ? Number(field.slice(label.length).split(",")[0]) : 0;
}

export async function redisScanFixture(url: URL, headers: Headers) {
  const port = Number(headers.get("x-compat-redis-port"));
  const operation = url.searchParams.get("operation");
  if (
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65_535 ||
    !["list", "clear"].includes(operation ?? "")
  ) {
    return new Response(null, { status: 400 });
  }
  const client = new Redis({
    host: "127.0.0.1",
    port,
    enableReadyCheck: false,
    connectTimeout: 1_000,
    maxRetriesPerRequest: 0,
    retryStrategy: () => null,
  });
  const storage = redisStorage({ client, keyPrefix: "scan-proof:" });
  try {
    if (operation === "list") {
      return Response.json({ keys: (await storage.listKeys()).sort() });
    }
    const readOnly = await storage.clear().then(
      () => false,
      (error: unknown) => error instanceof Error && error.message.includes("READONLY"),
    );
    return Response.json({ readOnly });
  } finally {
    client.disconnect();
  }
}

export async function redisStorageFixture(url: URL) {
  const scope = url.searchParams.get("scope");
  const legacy = url.searchParams.has("legacy");
  const connection = legacy
    ? process.env.BETTER_AUTH_TEST_LEGACY_REDIS_URL
    : process.env.BETTER_AUTH_TEST_REDIS_URL;
  if (!scope?.match(/^[a-z0-9-]+$/) || !connection) {
    return Response.json(
      { code: "REDIS_FIXTURE_UNAVAILABLE", message: "Redis fixture unavailable" },
      { status: 400 },
    );
  }

  const client = new Redis(connection, { maxRetriesPerRequest: 0, connectTimeout: 1_000 });
  const storage = redisStorage({ client });
  const prefix = `tenant-${scope}*[a]?:`;
  const scoped = redisStorage({ client, keyPrefix: prefix });
  const foreignKey = `tenant-${scope}XXaY:foreign`;
  const key = (name: string) => `${scope}-${name}`;
  const defaultKeys = [
    "zero",
    "negative",
    "positive",
    "one-use",
    "counter",
    "list",
    "concurrent",
    "invalid",
    "oversized",
    "numeric-set",
    "malformed-utf8",
  ].map(key);

  try {
    await storage.set(key("zero"), "zero", 0);
    await storage.set(key("negative"), "negative", -1);
    await storage.set(key("positive"), "positive", 60);
    const values = await Promise.all(defaultKeys.slice(0, 3).map((name) => storage.get(name)));
    const expirations = await Promise.all(
      defaultKeys.slice(0, 3).map((name) => client.ttl(`better-auth:${name}`)),
    );
    const rawValue = await client.get(`better-auth:${key("zero")}`);

    await storage.set(key("one-use"), "consume");
    const getdelCalls = async () =>
      counter(await client.info("commandstats"), "cmdstat_getdel:calls=");
    const delCalls = async () => counter(await client.info("commandstats"), "cmdstat_del:calls=");
    const commandErrors = async () =>
      counter(await client.info("errorstats"), "errorstat_ERR:count=");
    const getdelBefore = await getdelCalls();
    const errorsBefore = await commandErrors();
    const consumed = await storage.getAndDelete(key("one-use"));
    const deletesBeforeMiss = await delCalls();
    const missing = await storage.getAndDelete(key("one-use"));
    const usesExpectedGetDel = (await getdelCalls()) - getdelBefore === (legacy ? 0 : 2);
    const missesSkipDelete = (await delCalls()) === deletesBeforeMiss;
    const cachesFallback = (await commandErrors()) - errorsBefore === (legacy ? 1 : 0);
    await client.rpush(`better-auth:${key("list")}`, "entry");
    const rejectsWrongType = await storage.getAndDelete(key("list")).then(
      () => false,
      (error: unknown) => error instanceof Error && error.message.includes("WRONGTYPE"),
    );
    const increments = [
      await storage.increment(key("counter"), 60),
      await storage.increment(key("counter"), 120),
    ];
    const counterTtl = await client.ttl(`better-auth:${key("counter")}`);
    const concurrentIncrements = (
      await Promise.all(Array.from({ length: 8 }, () => storage.increment(key("concurrent"), 60)))
    ).sort((left, right) => left - right);
    const invalidTtls = await Promise.all(
      [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY].map((ttl) =>
        storage.increment(key("invalid"), ttl).then(
          () => false,
          (error: unknown) =>
            error instanceof TypeError &&
            error.message === "Redis storage increment ttl must be a positive integer",
        ),
      ),
    );
    const invalidCounter = await storage.get(key("invalid"));
    const oversizedRejected = await storage.increment(key("oversized"), 1e21).then(
      () => false,
      (error: unknown) => error instanceof Error && error.message.includes("out of range"),
    );
    const oversizedCounter = await storage.get(key("oversized"));
    const oversizedTtl = await client.ttl(`better-auth:${key("oversized")}`);
    const numericSetKey = key("numeric-set");
    const numericSetRawKey = `better-auth:${numericSetKey}`;
    const numericSetPersistent = [];
    for (const ttl of [undefined, Number.NaN, Number.NEGATIVE_INFINITY]) {
      await storage.set(numericSetKey, "persistent", ttl);
      numericSetPersistent.push((await client.ttl(numericSetRawKey)) === -1);
    }
    await storage.set(numericSetKey, "expiring", 60);
    const numericSetRejected = [];
    for (const ttl of [1.5, Number.POSITIVE_INFINITY]) {
      numericSetRejected.push(
        await storage.set(numericSetKey, "replacement", ttl).then(
          () => false,
          (error: unknown) => error instanceof Error && error.message.includes("out of range"),
        ),
      );
    }
    const numericSetTtl = await client.ttl(numericSetRawKey);
    const numericSetValue = await storage.get(numericSetKey);
    const binary = key("malformed-utf8");
    await client.set(`better-auth:${binary}`, Buffer.from([0x41, 0xe2, 0x28, 0xa1, 0x5a]));
    const binaryReads = [
      await storage.get(binary),
      await storage.getAndDelete(binary),
      await storage.get(binary),
    ];
    await storage.delete(key("positive"));
    const deleted = await storage.get(key("positive"));

    await client.set(foreignKey, "keep");
    for (let index = 0; index < 160; index++) {
      await scoped.set(`row-${index}`, String(index));
    }
    const listed = (await scoped.listKeys()).sort();
    await scoped.clear();
    const deletesBeforeEmptyClear = await delCalls();
    await scoped.clear();
    return Response.json({
      values,
      rawValue,
      persistent: expirations.slice(0, 2).map((ttl) => ttl === -1),
      expiring: expirations[2]! > 0 && expirations[2]! <= 60,
      taken: [consumed, missing],
      usesExpectedGetDel,
      missesSkipDelete,
      cachesFallback,
      rejectsWrongType,
      increments,
      concurrentIncrements,
      keepsDeadline: counterTtl > 0 && counterTtl <= 60,
      invalidTtls,
      invalidCounter,
      oversized: { rejected: oversizedRejected, counter: oversizedCounter, ttl: oversizedTtl },
      numericSet: {
        persistent: numericSetPersistent,
        rejected: numericSetRejected,
        keptDeadline: numericSetTtl > 0 && numericSetTtl <= 60,
        value: numericSetValue,
      },
      binaryReads,
      deleted,
      listed,
      cleared: (await scoped.listKeys()).length === 0,
      emptyClearSkipsDelete: (await delCalls()) === deletesBeforeEmptyClear,
      foreign: await client.get(foreignKey),
    });
  } finally {
    try {
      await client.del(
        ...defaultKeys.map((name) => `better-auth:${name}`),
        foreignKey,
        ...Array.from({ length: 160 }, (_, index) => `${prefix}row-${index}`),
      );
    } finally {
      client.disconnect();
    }
  }
}
