import { apiKeyClient } from "@better-auth/api-key/client";
import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "api-key schema overrides keep public fields and use the configured table for CRUD and admission",
  async (ctx) => {
    const profile = "api-key-custom-schema";
    const owner = createAuthClient({
      baseURL: ctx.baseURL,
      plugins: [apiKeyClient()],
      fetchOptions: { customFetchImpl: ctx.actor("owner", profile).fetch },
    });
    const caller = ctx.actor("key-caller", profile).client;
    const signup = await owner.signUp.email({
      email: ctx.uniqueEmail("api-key-custom-schema"),
      password: "password123",
      name: "Schema owner",
    });
    expect(signup.error).toBeNull();
    const userId = signup.data!.user.id;
    const state = async () => {
      const response = await ctx.rawRequest({
        path: `/__test/api-key-custom-schema/state?userId=${encodeURIComponent(userId)}`,
      });
      expect(response.status).toBe(200);
      return response.body;
    };

    const first = await owner.apiKey.create({ name: "Zulu", metadata: { stage: "created" } });
    const second = await owner.apiKey.create({ name: "Bravo" });
    expect(first.error).toBeNull();
    expect(second.error).toBeNull();
    const { id, key } = first.data!;
    const otherId = second.data!.id;
    const created = await state();
    expect(created).toEqual({
      tables: ["fixture_api_credentials"],
      rows: [
        { id: otherId, name: "Bravo", metadata: null, used: false },
        { id, name: "Zulu", metadata: { stage: "created" }, used: false },
      ],
    });
    const loaded = await owner.apiKey.get({ query: { id } });
    expect(loaded.error).toBeNull();
    expect(loaded.data).toMatchObject({ id, name: "Zulu", metadata: { stage: "created" } });

    const update = await owner.apiKey.update({
      keyId: id,
      name: "Alpha",
      metadata: { stage: "updated" },
    });
    expect(update.error).toBeNull();
    expect(update.data).toMatchObject({ id, name: "Alpha", metadata: { stage: "updated" } });
    const list = await owner.apiKey.list({ query: { sortBy: "name", sortDirection: "asc" } });
    expect(list.error).toBeNull();
    expect(list.data!.apiKeys.map(({ name }) => name)).toEqual(["Alpha", "Bravo"]);

    const admission = await caller.getSession({ fetchOptions: { headers: { "x-api-key": key } } });
    expect(admission.error).toBeNull();
    expect(admission.data?.user.id).toBe(userId);
    const admitted = await state();
    expect(admitted).toEqual({
      tables: ["fixture_api_credentials"],
      rows: [
        { id, name: "Alpha", metadata: { stage: "updated" }, used: true },
        { id: otherId, name: "Bravo", metadata: null, used: false },
      ],
    });

    const deletion = await owner.apiKey.delete({ keyId: id });
    expect(deletion.error).toBeNull();
    const deleted = await state();
    expect(deleted).toEqual({
      tables: ["fixture_api_credentials"],
      rows: [{ id: otherId, name: "Bravo", metadata: null, used: false }],
    });
    return ctx.snapshot({ created, loaded, update, list, admitted, deletion, deleted });
  },
  [
    "POST /api-key/create",
    "GET /api-key/get",
    "POST /api-key/update",
    "GET /api-key/list",
    "GET /get-session",
    "POST /api-key/delete",
  ],
);
