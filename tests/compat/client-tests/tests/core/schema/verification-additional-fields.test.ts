import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "verification adapter projects configured fields from their physical values",
  async (ctx) => {
    const identifier = "configured-verification-fields";
    async function call(operation: string, fields?: Record<string, unknown>) {
      const response = await ctx.rawRequest({
        path: "/__test/additional-fields/verification",
        method: "POST",
        json: { operation, identifier, fields },
      });
      expect(response.status).toBe(200);
      return response.body;
    }

    const created = await call("create", {
      payload: { z: 1, a: [true, null] },
      labels: ["a", "b"],
      flag: true,
      undeclared: "discarded by the adapter",
    });
    expect(created).toMatchObject({
      id: identifier,
      identifier,
      label: { stored: "initial:bound" },
      rotated: null,
      payload: { stored: '{"z":1,"a":[true,null]}' },
      labels: ["a", "b"],
      flag: { stored: 1 },
      pluginMarker: "PLUGIN-DEFAULT",
    });
    expect(created).not.toHaveProperty("undeclared");
    expect(await call("physical")).toEqual({
      label_cell: "initial:bound",
      rotated: null,
      payload: '{"z":1,"a":[true,null]}',
      labels: '["a","b"]',
      flag: 1,
      marker_cell: "plugin-default",
    });
    expect(await call("find")).toEqual(created);

    const updated = await call("update", { label: "changed", payload: null, flag: false });
    expect(updated).toMatchObject({
      label: { stored: "changed:bound" },
      rotated: "renewed",
      payload: { stored: "null" },
      labels: ["a", "b"],
      flag: { stored: 0 },
      pluginMarker: "PLUGIN-UPDATED",
    });
    expect(await call("find")).toEqual(updated);
    expect(await call("consume")).toEqual(updated);
    expect(await call("consume")).toBeNull();
    expect(await call("physical")).toBeNull();

    await call("create");
    expect(await call("replace-label", { label: "reject" })).toEqual({ rows: 1 });
    expect(await call("try-consume")).toEqual({ rejected: true });
    expect(await call("physical")).toMatchObject({ label_cell: "reject" });
    expect(await call("replace-label", { label: "recovered" })).toEqual({ rows: 1 });
    expect(await call("consume")).toMatchObject({ label: { stored: "recovered" } });

    expect(await call("reserve")).toBe(true);
    expect(await call("reserve")).toBe(false);
    expect(await call("physical")).toMatchObject({
      label_cell: "initial:bound",
      marker_cell: "plugin-default",
    });
    expect(await call("consume")).toMatchObject({
      identifier,
      label: { stored: "initial:bound" },
      pluginMarker: "PLUGIN-DEFAULT",
    });
  },
);

compatScenario("secondary-only verification keeps raw application and hook fields", async (ctx) => {
  const identifier = "cached-configured-verification-fields";
  async function call(operation: string, extra?: Record<string, unknown>) {
    const response = await ctx.rawRequest({
      path: "/__test/server-api/verification-storage",
      method: "POST",
      json: { operation, profile: "verification-storage-cache", identifier, ...extra },
    });
    expect(response.status).toBe(200);
    return response.body;
  }

  await call("configure", {
    action: { mutation: { callbackField: "added" }, updateMutation: { callbackField: null } },
  });
  const created = await call("create", { data: { value: "proof", label: { raw: [true, null] } } });
  expect(created).toMatchObject({
    value: "proof",
    label: { raw: [true, null] },
    callbackField: "added",
  });
  expect(created).not.toHaveProperty("id");
  expect(await call("find")).toEqual(created);

  const updated = await call("update", { data: { label: ["raw", "array"] } });
  expect(updated).toMatchObject({ value: "proof", label: ["raw", "array"], callbackField: null });
  expect(await call("find")).toEqual(updated);
  expect(await call("consume")).toEqual(updated);
  expect(await call("find")).toBeNull();
});

compatScenario(
  "memory verification fields survive commit with native arrays and booleans",
  async (ctx) => {
    const identifier = ctx.uniqueToken("memory-verification-fields");
    async function call(operation: string, fields?: Record<string, unknown>) {
      const response = await ctx.rawRequest({
        path: "/__test/additional-fields/verification-memory",
        method: "POST",
        json: { operation, identifier, fields },
      });
      expect(response.status).toBe(200);
      return response.body;
    }

    expect(await call("transaction-rollback", { label: "discarded" })).toEqual({
      rolledBack: true,
    });
    expect(await call("find")).toBeNull();

    const created = await call("transaction-create", {
      payload: { z: 1, a: [true, null] },
      labels: ["a", "b"],
      flag: true,
    });
    expect(created).toMatchObject({
      id: identifier,
      label: { stored: "initial:bound" },
      payload: { stored: '{"z":1,"a":[true,null]}' },
      labels: ["a", "b"],
      flag: { stored: true },
    });
    expect(created).not.toHaveProperty("rotated");
    expect(await call("find")).toEqual(created);

    const updated = await call("update", { label: "changed", payload: null, flag: false });
    expect(updated).toMatchObject({
      label: { stored: "changed:bound" },
      rotated: "renewed",
      payload: { stored: "null" },
      labels: ["a", "b"],
      flag: { stored: false },
    });
    expect(await call("consume")).toEqual(updated);
    expect(await call("find")).toBeNull();
  },
);
