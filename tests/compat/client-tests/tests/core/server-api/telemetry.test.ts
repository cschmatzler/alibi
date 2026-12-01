import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

import { expect } from "vitest";
import { z } from "zod";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "telemetry honors opt-in and test settings and shares a stable project ID",
  async (ctx) => {
    const events: Record<string, string | boolean | { count: number }>[] = [
      { type: "init", anonymousIdMatchesProject: true },
      { type: "first", anonymousIdMatchesProject: true, payload: { count: 1 } },
      { type: "next", anonymousIdMatchesProject: true, payload: { count: 2 } },
    ];
    const expected = [
      { label: "disabled", events: [] },
      { label: "test", events: [] },
      { label: "explicit", events },
      { label: "environment", events },
      { label: "skip-test", events },
    ];
    return assertExactJsonModel(expected, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/telemetry`);
      expect(response.status).toBe(200);
      return response;
    });
  },
);

compatScenario("telemetry posts a JSON envelope and debug mode bypasses transport", async (ctx) => {
  const transport = {
    method: "POST",
    contentType: "application/json",
    anonymousIdMatchesProject: true,
  };
  const expected = [
    { ...transport, type: "delivery", payload: { count: 3 } },
    { ...transport, type: "init", payload: null },
  ];
  return assertExactJsonModel(expected, async () => {
    const response = await ctx
      .actor()
      .fetch(`${ctx.baseURL}/api/auth/__test/telemetry?transport=http`);
    expect(response.status).toBe(200);
    return response;
  });
});

compatScenario(
  "telemetry derives project IDs from the local manifest, URL, or random fallback",
  async (ctx) => {
    const hash = (value: string) => createHash("sha256").update(value).digest("base64");
    const name = "telemetry-parity-app";
    const base = "https://explicit.telemetry-parity.test";
    return assertExactJsonModel(
      {
        concurrent: {
          first: hash(base + name),
          second: hash("https://parallel.telemetry-parity.test" + name),
          reusedSettledId: true,
        },
        named: { id: hash(name) },
        url: { id: hash(base) },
        random: { alphanumeric32: true, reused: true },
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/telemetry/projects`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
  },
);

compatScenario(
  "telemetry detects project dependencies, package managers, and environment precedence",
  async (ctx) => {
    const expected = {
      manifest: {
        environment: "production",
        packageManager: { name: "pnpm", version: "11.0.0" },
        database: { name: "postgresql", version: "8.0.0" },
        framework: { name: "next", version: "16.0.0" },
      },
      installed: {
        environment: "test",
        packageManager: { name: "cnpm", version: "6.1.0" },
        database: { name: "prisma", version: "5.0.0" },
        framework: { name: "sveltekit", version: "2.0.0" },
      },
      emptyManifest: {
        environment: "ci",
        packageManager: { name: "", version: "custom" },
      },
      fallbackDependencies: {
        environment: "development",
        packageManager: { name: "", version: "" },
        database: { name: "mysql", version: "3.0.0" },
        framework: { name: "hono", version: "4.0.0" },
      },
      bareProduction: { environment: "production" },
      testFlag: { environment: "test" },
      defaultDevelopment: { environment: "development" },
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/telemetry/fingerprints`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
  [],
  120_000,
);

compatScenario(
  "telemetry detects deployment vendors and preserves precedence between markers",
  async (ctx) => {
    const expected = {
      unrecognized: null,
      cloudflare: "cloudflare",
      workerd: "cloudflare",
      vercel: "vercel",
      netlify: "netlify",
      render: "render",
      aws: "aws",
      gcp: "gcp",
      azure: "azure",
      deno: "deno-deploy",
      fly: "fly-io",
      railway: "railway",
      heroku: "heroku",
      digitalocean: "digitalocean",
      koyeb: "koyeb",
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/telemetry/vendors`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
  [],
  120_000,
);

compatScenario(
  "telemetry distinguishes Docker, other containers, and native WSL",
  async (ctx) => {
    const ordinary = { isWSL: false, isDocker: false };
    const wsl = { isWSL: true, isDocker: false };
    const docker = { isWSL: false, isDocker: true };
    const expected = {
      nonLinux: ordinary,
      ordinaryLinux: ordinary,
      missingFiles: ordinary,
      wslRelease: wsl,
      wslVersion: wsl,
      dockerFile: docker,
      dockerCgroup: docker,
      containerOnWsl: ordinary,
      dockerOnWsl: docker,
      dockerCgroupOnWsl: docker,
      containerOnWslVersion: ordinary,
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/telemetry/containers`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
  [],
  120_000,
);

compatScenario(
  "telemetry reports auth settings and callback presence while limiting configuration fields",
  async (ctx) => {
    const cases = z
      .record(z.string(), z.object({ expected: z.json() }))
      .parse(
        JSON.parse(
          await readFile(
            new URL("../../../../fixtures/telemetry-auth-configuration.json", import.meta.url),
            "utf8",
          ),
        ),
      );
    const expected = Object.fromEntries(
      Object.entries(cases).map(([name, { expected }]) => [name, expected]),
    );
    return assertExactJsonModel({ node: expected, default: expected }, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/telemetry/auth-config`);
      expect(response.status).toBe(200);
      return response;
    });
  },
);

compatScenario(
  "telemetry reports JavaScript runtime precedence and absent versions from both entry points",
  async (ctx) => {
    const runtimes = {
      workerd: { name: "workerd", version: null },
      deno: { name: "deno", version: "2.5" },
      denoWithoutVersion: { name: "deno", version: null },
      bun: { name: "bun", version: "1.3" },
      bunWithoutVersion: { name: "bun", version: null },
      node: { name: "node", version: "22.19" },
      edge: { name: "edge", version: null },
      emptyNode: { name: "edge", version: null },
      emptyDeno: { name: "deno", version: "" },
    };
    const expected = Object.fromEntries(
      Object.entries(runtimes).map(([label, runtime]) => [
        label,
        { node: runtime, default: runtime },
      ]),
    );
    return assertExactJsonModel(expected, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/telemetry/runtime`);
      expect(response.status).toBe(200);
      return response;
    });
  },
  [],
  60_000,
);

compatScenario(
  "telemetry reports live host data and retains null fields in the portable entry point",
  async (ctx) => {
    const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/telemetry/system`);
    expect(response.status).toBe(200);
    const { host: live, ...portable } = await response.json();
    for (const field of ["systemPlatform", "systemRelease", "systemArchitecture"]) {
      expect(typeof live[field]).toBe("string");
      expect(live[field].length).toBeGreaterThan(0);
    }
    expect(live.cpuCount).toBeGreaterThan(0);
    expect(typeof live.cpuModel).toBe("string");
    expect(live.memory).toBeGreaterThan(0);
    expect(live.hasCpuSpeed).toBe(true);
    expect(typeof live.isWSL).toBe("boolean");
    expect(typeof live.isDocker).toBe("boolean");
    expect(live).not.toHaveProperty("isTTY");
    const unavailable = {
      systemPlatform: null,
      systemRelease: null,
      systemArchitecture: null,
      cpuCount: null,
      cpuModel: null,
      cpuSpeed: null,
      memory: null,
      isWSL: null,
      isDocker: null,
      isTTY: null,
    };
    expect(portable).toEqual({
      unknown: { deploymentVendor: null, ...unavailable },
      vercel: { deploymentVendor: "vercel", ...unavailable },
      workerd: { deploymentVendor: "cloudflare", ...unavailable },
    });
    return { live, portable };
  },
  [],
  60_000,
);
