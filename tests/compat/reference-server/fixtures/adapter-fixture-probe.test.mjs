import "./adapter-probe-coverage.mjs";
import { writeFile } from "node:fs/promises";

import { memoryAdapter } from "@better-auth/memory-adapter";
import { createTestSuite, testAdapter } from "@better-auth/test-utils/adapter";
import { expect } from "vitest";

const database = { user: [], session: [], account: [], verification: [] };
const observations = {};
const creationOrder = [];
let sequence = 0;
const customId = async () => `RAW-${++sequence}`;
const idProjections = [];
const transformId = (id) => {
  idProjections.push(id);
  return `OUT-${id}`;
};
const idPattern = /^[A-Za-z0-9]{32}$/;
const year = 365 * 24 * 60 * 60 * 1000;
const times = {
  user: ["createdAt", "updatedAt"],
  session: ["createdAt", "updatedAt", "expiresAt"],
  verification: ["createdAt", "updatedAt", "expiresAt"],
  account: ["createdAt", "updatedAt", "accessTokenExpiresAt", "refreshTokenExpiresAt"],
};
const randomized = {
  user: [],
  session: ["token", "userId"],
  verification: ["identifier", "value"],
  account: ["accountId", "userId", "accessToken", "refreshToken", "idToken"],
};

function observedRow(model, row, started, finished, inserted) {
  const result = {};
  for (const [field, value] of Object.entries(row)) {
    if (times[model].includes(field)) {
      const time = new Date(value).getTime();
      const before = field === "createdAt" ? started - year : started;
      expect(time).toBeGreaterThanOrEqual(before);
      expect(time).toBeLessThanOrEqual(finished);
      result[field] = true;
    } else if (randomized[model].includes(field) && !(inserted && field === "userId")) {
      const id = field === "identifier" ? value.replace(/^test:/, "") : value;
      if (field === "identifier") expect(value.startsWith("test:")).toBe(true);
      expect(id).toMatch(idPattern);
      result[field] = true;
    } else {
      result[field] = value;
    }
  }
  return result;
}

const fixtureSuite = createTestSuite("fixtures", { customIdGenerator: customId }, (helpers) => ({
  "generate core rows": async () => {
    const started = Date.now();
    const names = ["user", "session", "verification", "account"];
    const rows = [];
    for (const name of names) rows.push([name, await helpers.generate(name)]);
    const finished = Date.now();
    observations.generated = Object.fromEntries(
      rows.map(([model, row]) => [model, observedRow(model, row, started, finished, false)]),
    );
    expect(await helpers.generate("user")).toHaveProperty("name", "user-OUT-RAW-5");
  },
  "insert fixtures and link persisted users": async () => {
    const started = Date.now();
    const session = await helpers.insertRandom("session");
    const accounts = await helpers.insertRandom("account", 2);
    const finished = Date.now();
    const branch = (type, group) => [
      observedRow("user", group[0], started, finished, true),
      observedRow(type, group[1], started, finished, true),
    ];
    observations.inserted = {
      session: branch("session", session),
      accounts: accounts.map((rows) => branch("account", rows)),
      zero: await helpers.insertRandom("user", 0),
      creationOrder: [...creationOrder],
    };
  },
}));

const adapter = await testAdapter({
  adapter: () => (options) => {
    const inner = memoryAdapter(database)(options);
    return {
      ...inner,
      async create(input) {
        creationOrder.push([input.model, input.data.id, sequence]);
        if (input.model === "user") {
          return inner.create({ ...input, data: { ...input.data, id: `saved-${input.data.id}` } });
        }
        return inner.create(input);
      },
    };
  },
  tests: [fixtureSuite()],
  runMigrations: () => undefined,
  customIdGenerator: () => "runner-default",
  transformIdOutput: transformId,
  onFinish: () =>
    writeFile(
      process.env.ALIBI_ADAPTER_FIXTURE_RECEIPT,
      JSON.stringify({ ...observations, idProjections }),
    ),
});
adapter.execute();
