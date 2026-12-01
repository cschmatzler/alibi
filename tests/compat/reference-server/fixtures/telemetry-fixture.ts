import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { createTelemetry, getTelemetryAuthConfig } from "@better-auth/telemetry";

import { serveFixture } from "../http.ts";
import { runProgram } from "./cli-runner.ts";

// The reference process runs from the reference server package.
const fixtureProjectId = createHash("sha256")
  .update("https://explicit.telemetry-parity.testbetter-auth-compat-reference")
  .digest("base64");

type Environment = Record<"BETTER_AUTH_TELEMETRY" | "TEST", string>;

export async function telemetryFixture() {
  const outcomes = [];
  for (const [label, enabled, skipTestCheck, flag, test] of [
    ["disabled", false, false, "0", "false"],
    ["test", true, false, "0", "0"],
    ["explicit", true, false, "false", "false"],
    ["environment", false, false, "1", "false"],
    ["skip-test", false, true, "1", "true"],
  ] as const) {
    const env: Environment = { BETTER_AUTH_TELEMETRY: flag, TEST: test };
    const previous = Object.entries(env).map(([name]) => [name, process.env[name]] as const);
    Object.assign(process.env, env);
    try {
      const events: { type: string; anonymousIdMatchesProject: boolean; payload?: unknown }[] = [];
      const telemetry = await createTelemetry(
        {
          baseURL: `https://${label}.telemetry-parity.test`,
          telemetry: { enabled, debug: true },
        },
        {
          skipTestCheck,
          async customTrack(event) {
            events.push({
              type: event.type,
              anonymousIdMatchesProject: event.anonymousId === fixtureProjectId,
              ...(event.type === "init" ? {} : { payload: event.payload }),
            });
            if (event.type === "first") throw new Error("synthetic delivery failure");
          },
        },
      );
      await telemetry.publish({ type: "first", payload: { count: 1 } });
      await telemetry.publish({ type: "next", payload: { count: 2 } });
      outcomes.push({ label, events });
    } finally {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  }
  return Response.json(outcomes);
}

export async function telemetryTransportFixture() {
  const { promise: delivered, resolve } = Promise.withResolvers<void>();
  const receipts: { method: string; contentType: string | null; event: unknown }[] = [];
  const server = await serveFixture({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      receipts.push({
        method: request.method,
        contentType: request.headers.get("content-type"),
        event: await request.json(),
      });
      if (receipts.length === 2) resolve();
      return Response.json({ accepted: true });
    },
  });
  const endpoint = process.env.BETTER_AUTH_TELEMETRY_ENDPOINT;
  const debugFlag = process.env.BETTER_AUTH_TELEMETRY_DEBUG;
  process.env.BETTER_AUTH_TELEMETRY_ENDPOINT = server.url.href;
  process.env.BETTER_AUTH_TELEMETRY_DEBUG = "false";
  try {
    const baseURL = "https://explicit.telemetry-parity.test";
    const telemetry = await createTelemetry({ baseURL, telemetry: { enabled: true } });
    await telemetry.publish({ type: "delivery", payload: { count: 3 } });
    const deadline = AbortSignal.timeout(8_000);
    await Promise.race([delivered, once(deadline, "abort")]);
    const debug = await createTelemetry({ baseURL, telemetry: { enabled: true, debug: true } });
    await debug.publish({ type: "debug", payload: { count: 4 } });
    return Response.json(
      receipts
        .map(({ method, contentType, event }) => {
          const { type, anonymousId, payload } = event as {
            type: string;
            anonymousId?: string;
            payload: unknown;
          };
          return {
            method,
            contentType,
            type,
            anonymousIdMatchesProject: anonymousId === fixtureProjectId,
            payload: type === "init" ? null : payload,
          };
        })
        .sort((a, b) => a.type.localeCompare(b.type, "en")),
    );
  } finally {
    if (endpoint === undefined) delete process.env.BETTER_AUTH_TELEMETRY_ENDPOINT;
    else process.env.BETTER_AUTH_TELEMETRY_ENDPOINT = endpoint;
    if (debugFlag === undefined) delete process.env.BETTER_AUTH_TELEMETRY_DEBUG;
    else process.env.BETTER_AUTH_TELEMETRY_DEBUG = debugFlag;
    await server.stop(true);
  }
}

export async function telemetryProjectFixture() {
  const root = await mkdtemp(join(tmpdir(), "better-auth-project-"));
  const named = join(root, "named");
  const script = fileURLToPath(new URL("../probes/telemetry-project.mjs", import.meta.url));
  const run = async (cwd: string, mode: string) => {
    const result = await runProgram(script, cwd, [mode]);
    if (result.code !== 0) throw new Error("Pinned telemetry project probe failed");
    return JSON.parse(result.stdout);
  };
  try {
    await mkdir(named);
    await writeFile(join(named, "package.json"), JSON.stringify({ name: "telemetry-parity-app" }));
    return Response.json({
      concurrent: await run(named, "concurrent"),
      named: await run(named, "named"),
      url: await run(root, "url"),
      random: await run(root, "random"),
    });
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

export async function telemetryFingerprintFixture() {
  const cases = JSON.parse(
    await readFile(
      new URL("../../fixtures/telemetry-project-fingerprints.json", import.meta.url),
      "utf8",
    ),
  ) as {
    label: string;
    manifest?: Record<string, unknown>;
    installed?: Record<string, string>;
    env: Record<string, string>;
  }[];
  const root = await mkdtemp(join(tmpdir(), "better-auth-project-fingerprints-"));
  const script = fileURLToPath(new URL("../probes/telemetry-fingerprint.mjs", import.meta.url));
  const results: Record<string, unknown> = {};
  try {
    for (const { label, manifest, installed = {}, env } of cases) {
      const directory = join(root, label);
      await mkdir(directory);
      if (manifest !== undefined) {
        await writeFile(join(directory, "package.json"), JSON.stringify(manifest));
      }
      for (const [module, version] of Object.entries(installed)) {
        const packageDirectory = join(directory, "node_modules", module);
        await mkdir(packageDirectory, { recursive: true });
        await writeFile(join(packageDirectory, "package.json"), JSON.stringify({ version }));
      }
      const result = await runProgram(script, directory, [JSON.stringify(env)]);
      if (result.code !== 0) throw new Error(`Pinned telemetry fingerprint failed for ${label}`);
      results[label] = JSON.parse(result.stdout);
    }
    return Response.json(results);
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

export function telemetryVendorFixture() {
  return telemetryProbeCases("telemetry-deployment-vendors", "telemetry-vendor");
}

export function telemetryContainerFixture() {
  return telemetryProbeCases("telemetry-container-detection", "telemetry-container");
}

export function telemetryRuntimeFixture() {
  return telemetryProbeCases("telemetry-runtime", "telemetry-runtime");
}

export function telemetrySystemFixture() {
  return telemetryProbeCases("telemetry-system", "telemetry-system");
}

async function telemetryProbeCases(fixture: string, probe: string) {
  const cases = JSON.parse(
    await readFile(new URL(`../../fixtures/${fixture}.json`, import.meta.url), "utf8"),
  ) as { label: string }[];
  const root = await mkdtemp(join(tmpdir(), `better-auth-${fixture}-`));
  const script = fileURLToPath(new URL(`../probes/${probe}.mjs`, import.meta.url));
  const results: Record<string, unknown> = {};
  try {
    for (const { label, ...input } of cases) {
      const result = await runProgram(script, root, [JSON.stringify(input)]);
      if (result.code !== 0) throw new Error(`Pinned ${probe} probe failed for ${label}`);
      results[label] = JSON.parse(result.stdout);
    }
    return Response.json(results);
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

export async function telemetryAuthConfigFixture() {
  type Arguments = Parameters<typeof getTelemetryAuthConfig>;
  const cases = JSON.parse(
    await readFile(
      new URL("../../fixtures/telemetry-auth-configuration.json", import.meta.url),
      "utf8",
    ),
  ) as Record<
    string,
    {
      options: { socialProviders?: Record<string, unknown> };
      context?: Arguments[1];
      providerFactories?: string[];
    }
  >;
  const defaultEntry = new URL(
    "../node_modules/@better-auth/telemetry/dist/index.mjs",
    import.meta.url,
  );
  const { getTelemetryAuthConfig: getDefaultAuthConfig } = (await import(defaultEntry.href)) as {
    getTelemetryAuthConfig: typeof getTelemetryAuthConfig;
  };
  const node = Object.create(null) as Record<string, unknown>;
  const fallback = Object.create(null) as Record<string, unknown>;
  for (const [name, input] of Object.entries(cases)) {
    for (const id of input.providerFactories ?? []) {
      const providers = input.options.socialProviders!;
      const provider = providers[id];
      providers[id] = async () => provider;
    }
    const options = input.options as Arguments[0];
    node[name] = await getTelemetryAuthConfig(options, input.context);
    fallback[name] = await getDefaultAuthConfig(options, input.context);
  }
  return Response.json({ node, default: fallback });
}
