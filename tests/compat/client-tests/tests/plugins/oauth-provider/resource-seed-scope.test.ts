import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "OAuth process-scoped seeding keeps completed entries across instances",
  async (ctx) => {
    const actor = ctx.actor();
    const control = async (context: string, action: string, options: object = {}, status = 200) => {
      const response = await actor.fetch(
        `${ctx.baseURL}/__test/server-api/oauth-provider-clients`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ mode: "resource-seed", context, action, ...options }),
          signal: AbortSignal.timeout(8_000),
        },
      );
      expect(response.status, action).toBe(status);
      return response.json();
    };
    const first = { identifier: "https://api.fixture.test/process-seed/first", name: "Configured" };
    const second = { identifier: "https://api.fixture.test/process-seed/second", name: "Second" };
    const skipped = { identifier: "local-resource", name: "Previously skipped" };
    const boot = async (context: string, resources: object[], options: object = {}) => {
      expect(
        await control(context, "resource-seed-init", {
          resources,
          resourceSeedScope: "process",
          resourceSeedMode: "overwrite",
          ...options,
        }),
      ).toEqual({ initialized: true });
    };
    const read = async (context: string, identifier: string) => {
      const row = (await control(context, "resource-seed-row", { identifier })) as {
        name: string;
      } | null;
      return row?.name ?? null;
    };

    await boot("process-first", [first]);
    expect(await read("process-first", first.identifier)).toBe("Configured");
    expect(
      await control("process-first", "resource-external-update", {
        identifier: first.identifier,
        body: { name: "Edited by admin" },
      }),
    ).toEqual({ updated: true });
    await boot("process-repeated", [first, second]);
    const retained = await read("process-repeated", first.identifier);
    const additional = await read("process-repeated", second.identifier);
    expect(retained).toBe("Edited by admin");
    expect(additional).toBe("Second");

    await boot("process-isolated", [first], { isolated: true });
    const isolated = await read("process-isolated", first.identifier);
    expect(isolated).toBeNull();
    await boot("adapter-isolated", [first], { isolated: true, resourceSeedScope: "adapter" });
    const adapter = await read("adapter-isolated", first.identifier);
    expect(adapter).toBe("Configured");

    await boot("process-skipped", [skipped]);
    expect(await read("process-skipped", skipped.identifier)).toBeNull();
    await boot("process-accepted", [skipped], { customIdentifiers: true });
    const accepted = await read("process-accepted", skipped.identifier);
    expect(accepted).toBe("Previously skipped");

    const written = {
      identifier: "https://api.fixture.test/process-seed/written",
      name: "Written",
    };
    const unfinished = {
      identifier: "https://api.fixture.test/process-seed/unfinished",
      name: "Retried",
    };
    await boot("process-partial", [written, unfinished], {
      failedSeedIdentifier: unfinished.identifier,
    });
    expect(await read("process-partial", written.identifier)).toBe("Written");
    expect(await read("process-partial", unfinished.identifier)).toBeNull();
    expect(
      await control("process-partial", "resource-external-update", {
        identifier: written.identifier,
        body: { name: "Edited before retry" },
      }),
    ).toEqual({ updated: true });
    await boot("process-retry", [written, unfinished]);
    const previous = await read("process-retry", written.identifier);
    const retried = await read("process-retry", unfinished.identifier);
    expect(previous).toBe("Edited before retry");
    expect(retried).toBe("Retried");

    const adapterResource = "https://api.fixture.test/process-seed/adapter-completed";
    await boot("adapter-completed", [{ identifier: adapterResource, name: "From config" }], {
      resourceSeedScope: "adapter",
      registrationResources: true,
      options: { clientRegistrationDefaultResources: [adapterResource] },
    });
    expect(await read("adapter-completed", adapterResource)).toBe("From config");
    await control("adapter-completed", "resource-external-update", {
      identifier: adapterResource,
      body: { name: "Edited after startup" },
    });
    expect(
      await control(
        "adapter-completed",
        "register",
        { body: { redirect_uris: ["https://client.fixture.test/callback"] } },
        201,
      ),
    ).toMatchObject({ resources: [adapterResource] });
    const adapterRetained = await read("adapter-completed", adapterResource);
    expect(adapterRetained).toBe("Edited after startup");

    const concurrency = [];
    for (const scope of ["adapter", "process"]) {
      const context = `concurrent-seed-${scope}`;
      const identifier = `https://api.fixture.test/process-seed/concurrent/${scope}`;
      await boot(context, [{ identifier, name: "From config" }], {
        resourceSeedScope: scope,
        resourceSeedMode: "merge",
        gateSeed: true,
        registrationResources: true,
        options: { clientRegistrationDefaultResources: [identifier] },
      });
      const register = () =>
        control(
          context,
          "register",
          {
            body: { redirect_uris: ["https://client.fixture.test/callback"] },
          },
          201,
        );
      const delayed = register();
      void delayed.catch(() => {});
      try {
        expect(await control(context, "resource-seed-wait")).toEqual({ ready: true });
        expect(await register()).toMatchObject({ resources: [identifier] });
        expect(
          await control(context, "resource-external-update", {
            identifier,
            body: { name: "Edited while the first seed was pending" },
          }),
        ).toEqual({ updated: true });
      } finally {
        await control(context, "resource-seed-release");
      }
      expect(await delayed).toMatchObject({ resources: [identifier] });
      const name = await read(context, identifier);
      expect(name).toBe("Edited while the first seed was pending");
      concurrency.push({ scope, name });
    }
    return {
      retained,
      additional,
      isolated,
      adapter,
      accepted,
      previous,
      retried,
      adapterRetained,
      concurrency,
    };
  },
);
