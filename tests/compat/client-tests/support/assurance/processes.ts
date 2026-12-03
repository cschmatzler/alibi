import { createHash } from "node:crypto";
import { constants, createReadStream } from "node:fs";
import { copyFile, mkdir, open, readlink, rm, stat } from "node:fs/promises";
import { dirname, join, resolve, sep } from "node:path";
import { setTimeout } from "node:timers/promises";

import { z } from "zod";

import contextSecrets from "../../../fixtures/context-secrets.json" with { type: "json" };
import { serveFixture } from "../../../reference-server/http.ts";
import { writeArtifact } from "../../../support/files.ts";
import {
  activeChildren,
  CLIENT_ROOT,
  command,
  COMPAT_ROOT,
  digest,
  harnessDigest,
  localURL,
  REFERENCE_ROOT,
  REPO_ROOT,
  readJSON,
  spawnOwned,
  writeJSON,
} from "./common";
import { coverageSchema, pinnedTestSchema, type ScenarioOutcome } from "./evidence";
import type { Inventory, RuntimeMutation } from "./inventory";
import { type ReferenceScope, referenceScopeDigest } from "./reference-scope";
import { sdkExportReceiptSchema } from "./sdk-export";

export const fixtureEnvironmentSchema = z.enum([
  "dev",
  "development",
  "test",
  "test-flag",
  "trusted-origins",
  "base-url",
  "secret-primary",
  "secret-legacy",
  "secret-rotation",
]);
export type FixtureEnvironment = z.infer<typeof fixtureEnvironmentSchema> | "oauth-proxy";

export type ManagedFixture = {
  adapterCallbackEvidence?: boolean;
  url: string;
  bridge?: string;
  inventoryPath: string;
  sourceMutationPath?: string;
  stop(): Promise<void>;
};

const assignedPorts = new Set<number>();

async function freePort(): Promise<number> {
  // Keep fixture assignments out of the standard outgoing ephemeral range:
  // health requests must not acquire a child's port before it binds.
  for (;;) {
    const port = 10_000 + Math.floor(Math.random() * 20_000);
    if (assignedPorts.has(port)) continue;
    let server: Awaited<ReturnType<typeof serveFixture>>;
    try {
      // The Rust fixture binds all IPv4 interfaces. Testing only loopback can
      // miss an existing listener on another address.
      server = await serveFixture({ hostname: "0.0.0.0", port, fetch: () => new Response() });
    } catch (error) {
      if ((error as { code?: string }).code === "EADDRINUSE") continue;
      throw error;
    }
    assignedPorts.add(port);
    await server.stop(true);
    return port;
  }
}

async function waitUntil(check: () => Promise<boolean>, exited: () => boolean, label: string) {
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    if (exited()) {
      throw new Error(`${label} exited before readiness; see its fixture log`);
    }
    if (await check()) {
      return;
    }
    await setTimeout(100);
  }
  throw new Error(`${label} readiness timed out`);
}

export async function startFixture(options: {
  directory: string;
  runId: string;
  role: string;
  inventoryPath: string;
  instrument?: boolean;
  sourceMutation?: RuntimeMutation;
  mutationCountersOnly?: boolean;
  rustExecutable?: string;
  rustBackend?: "sqlx" | "seaorm";
  cliTargetDirectory?: string;
  salesforceControl?: string;
  fixtureEnvironment?: FixtureEnvironment;
  referenceScope?: ReferenceScope;
  adapterCallbackEvidence?: boolean;
}): Promise<ManagedFixture> {
  await mkdir(options.directory, { recursive: true });
  const sourceMutationPath = options.sourceMutation
    ? join(options.directory, `${options.role}-source-mutation.json`)
    : undefined;
  const adapterCallbackEvidence = options.adapterCallbackEvidence ?? true;
  if (sourceMutationPath) await writeJSON(sourceMutationPath, options.sourceMutation);
  const port = await freePort();
  const url = `http://localhost:${port}`;
  const proxyEnvironment = options.fixtureEnvironment === "oauth-proxy";
  const trustedOriginEnvironment = options.fixtureEnvironment === "trusted-origins";
  const testFlag = options.fixtureEnvironment === "test-flag" || trustedOriginEnvironment;
  const legacySecret = options.fixtureEnvironment === "secret-legacy";
  const rotatingSecret = options.fixtureEnvironment === "secret-rotation";
  const primarySecret = options.fixtureEnvironment === "secret-primary" || rotatingSecret;
  const secretEnvironment = primarySecret || legacySecret;
  const baseUrlEnvironment = options.fixtureEnvironment === "base-url";
  const nodeEnvironment =
    proxyEnvironment || testFlag || secretEnvironment || baseUrlEnvironment
      ? "production"
      : (options.fixtureEnvironment ?? "production");
  const bridge = options.instrument
    ? join(options.directory, `${options.role}-bridge.json`)
    : undefined;
  const salesforceProxy = options.salesforceControl
    ? await readSalesforceProxy(options.salesforceControl)
    : undefined;

  if (bridge) {
    await rm(bridge, { force: true });
  }

  const log = await open(join(options.directory, `${options.role}-fixture.log`), "w", 0o600);
  const child = spawnOwned(
    options.rustExecutable
      ? [options.rustExecutable]
      : [
          "nub",
          ...(options.instrument
            ? [`--import=${join(CLIENT_ROOT, "support/assurance/coverage-preload.ts")}`]
            : []),
          "server.ts",
        ],
    {
      cwd: options.rustExecutable ? REPO_ROOT : REFERENCE_ROOT,
      env: {
        ...process.env,
        ...(options.referenceScope && {
          BETTER_AUTH_COMPAT_BACKEND: undefined,
          COMPAT_ASSURANCE_NODE_RUNTIME: options.referenceScope.node.runtime,
        }),
        ...(options.cliTargetDirectory && { CARGO_TARGET_DIR: options.cliTargetDirectory }),
        PORT: String(port),
        NODE_ENV: nodeEnvironment,
        BETTER_AUTH_URL: baseUrlEnvironment ? "http://localhost:5147" : undefined,
        NEXT_PUBLIC_BETTER_AUTH_URL: undefined,
        PUBLIC_BETTER_AUTH_URL: undefined,
        NUXT_PUBLIC_BETTER_AUTH_URL: undefined,
        NUXT_PUBLIC_AUTH_URL: undefined,
        BASE_URL: baseUrlEnvironment ? "https://configured.example.test/backend/auth" : undefined,
        ...(proxyEnvironment && {
          VERCEL_URL: undefined,
          NETLIFY_URL: url,
          BETTER_AUTH_URL: `http://127.0.0.1:${port}`,
        }),
        BETTER_AUTH_TRUSTED_ORIGINS: trustedOriginEnvironment
          ? "http://app1.com,,http://app2.com, https://spaced.example.test,https://*.trusted.example.test,,"
          : undefined,
        BETTER_AUTH_SECRET: primarySecret ? contextSecrets.primary : legacySecret ? "" : undefined,
        AUTH_SECRET: secretEnvironment ? contextSecrets.fallback : undefined,
        BETTER_AUTH_SECRETS: rotatingSecret
          ? `3:${contextSecrets.rotated},1:${contextSecrets.previous}`
          : undefined,
        TEST: testFlag ? "0" : "false",
        NO_PROXY: "localhost,127.0.0.1",
        no_proxy: "localhost,127.0.0.1",
        ...(salesforceProxy
          ? {
              HTTPS_PROXY: salesforceProxy,
              https_proxy: salesforceProxy,
              SSL_CERT_FILE: join(COMPAT_ROOT, "fixtures/generic-preset-transport/ca-bundle.pem"),
            }
          : {}),
        COMPAT_ASSURANCE_RUN_ID: options.runId,
        COMPAT_ASSURANCE_ADAPTER_CALLBACKS: adapterCallbackEvidence ? "1" : undefined,
        COMPAT_ASSURANCE_INVENTORY: options.inventoryPath,
        COMPAT_ASSURANCE_BRIDGE_FILE: bridge,
        COMPAT_ASSURANCE_SOURCE_MUTATION_PATH: sourceMutationPath,
        COMPAT_ASSURANCE_MUTATION_COUNTERS_ONLY: options.mutationCountersOnly ? "1" : undefined,
      },
      stdout: log.fd,
      stderr: log.fd,
    },
  );
  let stopped = false;

  async function stop() {
    if (stopped) {
      return;
    }

    stopped = true;

    if (child.exitCode === null) {
      child.kill("SIGTERM");
      await Promise.race([child.exited, setTimeout(2000)]);
      if (child.exitCode === null) {
        child.kill("SIGKILL");
      }
    }

    await child.exited;
    child.kill("SIGKILL");
    activeChildren.delete(child);
    await log.close();
  }

  try {
    await waitUntil(
      async () => {
        let response: Response;
        try {
          response = await fetch(`${url}/__health`, { signal: AbortSignal.timeout(1000) });
        } catch {
          return false;
        }
        if (!response.ok) return false;
        if (options.rustBackend) {
          const health = (await response.json()) as { backend?: unknown; assuranceRunId?: unknown };
          if (health.backend !== options.rustBackend || health.assuranceRunId !== options.runId) {
            throw new Error(
              `Expected the run-owned ${options.rustBackend} fixture: ${options.rustExecutable}`,
            );
          }
        }
        return true;
      },
      () => child.exitCode !== null,
      options.role,
    );
    if (bridge) {
      await waitUntil(
        async () => {
          try {
            const value = (await readJSON(bridge)) as { runId?: unknown };
            return value.runId === options.runId;
          } catch {
            return false;
          }
        },
        () => child.exitCode !== null,
        "coverage bridge",
      );
    }
    return {
      url,
      bridge,
      inventoryPath: options.inventoryPath,
      sourceMutationPath,
      adapterCallbackEvidence,
      stop,
    };
  } catch (error) {
    await stop();
    throw error;
  }
}

async function readSalesforceProxy(baseURL: string) {
  const response = await fetch(new URL("/__test/salesforce-transport/config", localURL(baseURL)), {
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    throw new Error(`Salesforce transport fixture responded with ${response.status}`);
  }
  const { proxyURL } = z.object({ proxyURL: z.string() }).parse(await response.json());
  return localURL(proxyURL).origin;
}

export async function buildRustExecutable(directory: string): Promise<{
  executable: string;
  backend: "sqlx" | "seaorm";
}> {
  const backend = process.env.BETTER_AUTH_COMPAT_BACKEND ?? "sqlx";
  if (backend !== "sqlx" && backend !== "seaorm") {
    throw new Error(`Unknown Rust fixture backend: ${backend}`);
  }

  // Cargo writes the final executable to a fixed filename and releases its lock
  // before the runner copies it. Separate backends and checkouts that share a
  // target root so another build cannot replace the executable during that gap.
  const targetRoot = resolve(
    REPO_ROOT,
    process.env.CARGO_TARGET_DIR || "tests/compat/rust-server/target",
  );
  // A build cache may evict the directory while its Cargo target link remains.
  const linkedTarget = await readlink(targetRoot).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "EINVAL" && error.code !== "ENOENT") throw error;
    return undefined;
  });
  if (linkedTarget) await mkdir(resolve(dirname(targetRoot), linkedTarget), { recursive: true });
  const targetDirectory = join(targetRoot, "assurance", backend, digest(REPO_ROOT));
  const build = await command(
    [
      "cargo",
      "build",
      "--locked",
      "--manifest-path",
      "tests/compat/rust-server/Cargo.toml",
      "--target-dir",
      targetDirectory,
      "--message-format=json-render-diagnostics",
      ...(backend === "seaorm" ? ["--features", "seaorm"] : []),
    ],
    { cwd: REPO_ROOT, timeoutMs: 1_800_000 },
  );

  if (build.code !== 0) {
    throw new Error(`Rust fixture build failed:\n${build.stderr}`);
  }

  for (const line of build.stdout.split("\n")) {
    let message: { target?: { name?: string }; executable?: string | null };
    try {
      message = JSON.parse(line);
    } catch {
      /* Cargo diagnostic text is not an artifact. */
      continue;
    }
    if (message.target?.name === "compat-rust-server" && typeof message.executable === "string") {
      // Keep the tested executable available for later report verification.
      const executable = join(directory, "compat-rust-server");
      await copyFile(message.executable, executable, constants.COPYFILE_FICLONE);
      return { executable, backend };
    }
  }

  throw new Error("Cargo did not report the Rust fixture executable");
}

export type SuiteResult = {
  runId: string;
  inventoryDigest: string;
  harnessDigest: string;
  paths: string[];
  shard?: string;
  selectedScenarios?: string[];
  referenceScopeDigest?: string;
  code: number;
  timedOut: boolean;
  complete: boolean;
  registered: string[];
  outcomes: ScenarioOutcome[];
  wireCandidates: unknown[];
  pendingWireCookies?: unknown[];
  wireReceipts: unknown[];
  exactJsonPairs?: unknown[];
  exactStatusPairs?: unknown[];
  exactHeaderPairs?: unknown[];
  exactCookiePairs?: unknown[];
  errors: string[];
};

const scenarioNamesSchema = z.array(z.string().refine((name) => name.trim().length > 0)).min(1);
const scenarioSelectionSchema = scenarioNamesSchema.refine(
  (names) => names.every((name, index) => index === 0 || names[index - 1]! < name),
  "Scenario selection must be sorted and unique",
);

export const suiteSchema = z
  .object({
    runId: z.string().min(1),
    inventoryDigest: z.string().min(1),
    harnessDigest: z.string().min(1),
    paths: z.array(z.string()).min(1),
    selectedScenarios: scenarioSelectionSchema.optional(),
    shard: z
      .string()
      .regex(/^\d+\/\d+$/)
      .optional(),
    referenceScopeDigest: z
      .string()
      .regex(/^[a-f0-9]{64}$/)
      .optional(),
    code: z.number().int(),
    timedOut: z.boolean(),
    complete: z.boolean(),
    registered: z.array(z.string()),
    outcomes: z.array(
      z
        .object({
          name: z.string(),
          file: z.string().min(1).optional(),
          status: z.enum(["passed", "failed"]),
          failure: z
            .enum([
              "comparison",
              "assertion",
              "model",
              "invalid-sequence",
              "scenario",
              "infrastructure",
            ])
            .optional(),
          signature: z.string().optional(),
          paths: z.array(z.string()).optional(),
          phase: z.enum(["TS", "Rust"]).optional(),
          reproduction: z.unknown().optional(),
          pinnedTests: z.array(pinnedTestSchema).min(1).optional(),
          adapterCallbacks: z
            .object({ TS: z.string().min(1), Rust: z.string().min(1) })
            .strict()
            .optional(),
          sdkExport: sdkExportReceiptSchema.optional(),
          coverage: z
            .object({
              TS: coverageSchema.optional(),
              Rust: coverageSchema.optional(),
            })
            .strict(),
        })
        .passthrough(),
    ),
    wireCandidates: z.array(z.unknown()),
    pendingWireCookies: z.array(z.unknown()).optional(),
    wireReceipts: z.array(z.unknown()),
    exactJsonPairs: z.array(z.unknown()).optional(),
    exactStatusPairs: z.array(z.unknown()).optional(),
    exactHeaderPairs: z.array(z.unknown()).optional(),
    exactCookiePairs: z.array(z.unknown()).optional(),
    errors: z.array(z.string()),
  })
  .strict();

const suiteJournalFields = {
  registered: true,
  outcomes: true,
  wireCandidates: true,
  pendingWireCookies: true,
  wireReceipts: true,
  exactJsonPairs: true,
  exactStatusPairs: true,
  exactHeaderPairs: true,
  exactCookiePairs: true,
} as const;
const suiteReceiptSchema = suiteSchema.omit(suiteJournalFields).extend({
  journalDigest: z.string().regex(/^[0-9a-f]{64}$/),
});

function scenarioSelectionErrors(
  registered: ReadonlySet<string>,
  selectedScenarios: string[],
  allowSubset: boolean,
) {
  const requested = new Set(selectedScenarios);
  const extra = [...registered].filter((name) => !requested.has(name));
  const missing = allowSubset ? [] : selectedScenarios.filter((name) => !registered.has(name));
  return [
    ...(extra.length ? [`Unrequested compatibility scenarios: ${extra.join(", ")}`] : []),
    ...(missing.length ? [`Missing requested compatibility scenarios: ${missing.join(", ")}`] : []),
  ];
}

function scenarioJournalErrors(
  registered: string[],
  outcomes: ScenarioOutcome[],
  selectedScenarios: string[] | undefined,
  shard: string | undefined,
) {
  const names = new Set(registered);
  const completed = new Set(outcomes.map(({ name }) => name));
  const errors: string[] = [];
  if (!registered.length && !(selectedScenarios && shard)) {
    errors.push("No compatibility scenarios were registered");
  }
  if (selectedScenarios) errors.push(...scenarioSelectionErrors(names, selectedScenarios, !!shard));
  if (names.size !== registered.length) errors.push("Duplicate compatibility scenario names");
  if (
    completed.size !== outcomes.length ||
    registered.some((name) => !completed.has(name)) ||
    outcomes.some(({ name }) => !names.has(name))
  ) {
    errors.push("Scenario execution did not match the registered suite");
  }
  return errors;
}

function validateSelectedReceipt(suite: SuiteResult): SuiteResult {
  const { selectedScenarios, registered, outcomes, shard, code, timedOut } = suite;
  if (!selectedScenarios || !suite.complete) return suite;
  const errors = scenarioJournalErrors(registered, outcomes, selectedScenarios, shard);
  if (timedOut || (code !== 0 && outcomes.every(({ status }) => status === "passed"))) {
    errors.push("Runner failed outside recorded compatibility scenarios");
  }
  return errors.length
    ? { ...suite, complete: false, errors: [...suite.errors, ...errors] }
    : suite;
}

async function readSuiteJournal(path: string, runId: string) {
  const hash = createHash("sha256");
  const registered: string[] = [];
  const outcomes: ScenarioOutcome[] = [];
  const wireCandidates: unknown[] = [];
  const pendingWireCookies: unknown[] = [];
  const wireReceipts: unknown[] = [];
  const exactJsonPairs: unknown[] = [];
  const exactStatusPairs: unknown[] = [];
  const exactHeaderPairs: unknown[] = [];
  const exactCookiePairs: unknown[] = [];
  let foreign = false;
  function readEvent(line: Buffer) {
    if (!line.length || (line.length === 1 && line[0] === 0x0d)) return;
    const event = JSON.parse(line.toString("utf8")) as Record<string, unknown>;
    if (event.runId !== runId) foreign = true;
    switch (event.event) {
      case "registered":
        registered.push(String(event.name));
        break;
      case "finished":
        outcomes.push(event as unknown as ScenarioOutcome);
        break;
      case "wire-candidate":
        wireCandidates.push(event.candidate);
        break;
      case "wire-pending-cookie":
        pendingWireCookies.push(event.target);
        break;
      case "wire-receipt":
        wireReceipts.push(event);
        break;
      case "wire-exact-json":
        exactJsonPairs.push(event);
        break;
      case "wire-exact-status":
        exactStatusPairs.push(event);
        break;
      case "wire-exact-header":
        exactHeaderPairs.push(event);
        break;
      case "wire-exact-cookie":
        exactCookiePairs.push(event);
        break;
    }
  }
  // JSONL uses LF delimiters. JSON strings can contain literal U+2028 and U+2029.
  let fragments: Buffer[] = [];
  for await (const chunk of createReadStream(path)) {
    hash.update(chunk);
    let start = 0;
    for (let end = chunk.indexOf(0x0a, start); end !== -1; end = chunk.indexOf(0x0a, start)) {
      const line = chunk.subarray(start, end);
      if (fragments.length) {
        fragments.push(line);
        readEvent(Buffer.concat(fragments));
        fragments = [];
      } else {
        readEvent(line);
      }
      start = end + 1;
    }
    if (start < chunk.length) fragments.push(chunk.subarray(start));
  }
  if (fragments.length) readEvent(Buffer.concat(fragments));

  return {
    entries: {
      registered,
      outcomes,
      wireCandidates,
      ...(pendingWireCookies.length > 0 && { pendingWireCookies }),
      wireReceipts,
      exactJsonPairs,
      ...(exactStatusPairs.length > 0 && { exactStatusPairs }),
      ...(exactHeaderPairs.length > 0 && { exactHeaderPairs }),
      ...(exactCookiePairs.length > 0 && { exactCookiePairs }),
    },
    journalDigest: hash.digest("hex"),
    foreign,
  };
}

export async function readSuiteReceipt(
  directory: string,
  record?: (path: string, value: unknown) => void,
): Promise<SuiteResult> {
  const raw = await readJSON(join(directory, "suite.json"));
  if (!raw || typeof raw !== "object" || !("journalDigest" in raw)) {
    if (record) throw new Error(`Shared reference evidence requires a journal in ${directory}`);
    return validateSelectedReceipt(suiteSchema.parse(raw));
  }
  const { journalDigest, ...metadata } = suiteReceiptSchema.parse(raw);
  const journal = await readSuiteJournal(join(directory, "events.jsonl"), metadata.runId);
  if (journal.journalDigest !== journalDigest) {
    throw new Error(`Suite journal digest does not match its receipt in ${directory}`);
  }
  if (journal.foreign && metadata.complete) {
    throw new Error(`Complete suite receipt points to foreign events in ${directory}`);
  }
  record?.(join(directory, "suite.json"), raw);
  return validateSelectedReceipt(suiteSchema.parse({ ...metadata, ...journal.entries }));
}

export function suiteShardDirectory(directory: string, index: number, count: number) {
  return count === 1 ? directory : join(directory, `shard-${index + 1}`);
}

export async function readSuiteShards(
  directory: string,
  count: number,
  record?: Parameters<typeof readSuiteReceipt>[1],
): Promise<SuiteResult> {
  const first = await readSuiteReceipt(suiteShardDirectory(directory, 0, count), record);
  if (count === 1) return first;
  const rest: SuiteResult[] = [];
  for (let index = 1; index < count; index++) {
    rest.push(await readSuiteReceipt(suiteShardDirectory(directory, index, count), record));
  }
  return mergeBaselineShards(first, rest);
}

export function mergeBaselineShards(first: SuiteResult, rest: SuiteResult[]): SuiteResult {
  const shards = [first, ...rest].map(validateSelectedReceipt);
  const errors = shards.flatMap(({ errors }, index) =>
    errors.map((error) => `Shard ${index + 1}: ${error}`),
  );
  const paths = JSON.stringify(first.paths);
  const selection = JSON.stringify(first.selectedScenarios);
  const registered = shards.flatMap((suite) => suite.registered);
  if (
    shards.some(
      (suite, index) =>
        suite.shard !== `${index + 1}/${shards.length}` ||
        suite.runId !== first.runId ||
        suite.inventoryDigest !== first.inventoryDigest ||
        suite.harnessDigest !== first.harnessDigest ||
        suite.referenceScopeDigest !== first.referenceScopeDigest ||
        JSON.stringify(suite.paths) !== paths,
    )
  ) {
    errors.push("Baseline shards have different execution fingerprints, test filters or positions");
  }
  const pendingWireCookies = shards.flatMap((suite) => suite.pendingWireCookies ?? []);
  const exactStatusPairs = shards.flatMap((suite) => suite.exactStatusPairs ?? []);
  const exactHeaderPairs = shards.flatMap((suite) => suite.exactHeaderPairs ?? []);
  const exactCookiePairs = shards.flatMap((suite) => suite.exactCookiePairs ?? []);
  if (shards.some((suite) => JSON.stringify(suite.selectedScenarios) !== selection)) {
    errors.push("Baseline shards have different exact scenario selections");
  }
  if (new Set(registered).size !== registered.length) {
    errors.push("A compatibility scenario was registered in multiple baseline shards");
  }
  if (first.selectedScenarios) {
    errors.push(...scenarioSelectionErrors(new Set(registered), first.selectedScenarios, false));
  }
  return {
    runId: first.runId,
    inventoryDigest: first.inventoryDigest,
    harnessDigest: first.harnessDigest,
    ...(first.referenceScopeDigest && { referenceScopeDigest: first.referenceScopeDigest }),
    paths: first.paths,
    ...(first.selectedScenarios && { selectedScenarios: first.selectedScenarios }),
    code: shards.find(({ code }) => code !== 0)?.code ?? 0,
    timedOut: shards.some(({ timedOut }) => timedOut),
    complete: !errors.length && shards.every(({ complete }) => complete),
    registered,
    outcomes: shards.flatMap(({ outcomes }) => outcomes),
    wireCandidates: shards.flatMap(({ wireCandidates }) => wireCandidates),
    ...(pendingWireCookies.length > 0 && { pendingWireCookies }),
    wireReceipts: shards.flatMap(({ wireReceipts }) => wireReceipts),
    exactJsonPairs: shards.flatMap(({ exactJsonPairs }) => exactJsonPairs ?? []),
    ...(exactStatusPairs.length > 0 && { exactStatusPairs }),
    ...(exactHeaderPairs.length > 0 && { exactHeaderPairs }),
    ...(exactCookiePairs.length > 0 && { exactCookiePairs }),
    errors,
  };
}

export async function runSuite(options: {
  directory: string;
  runId: string;
  inventory: Inventory;
  left: ManagedFixture;
  right: ManagedFixture;
  paths: string[];
  shard?: string;
  timeoutMs?: number;
  mutationCountersOnly?: boolean;
  referenceScope?: ReferenceScope;
  env?: Record<string, string | undefined>;
}): Promise<SuiteResult> {
  const rawSelection = options.env?.COMPAT_ASSURANCE_SCENARIOS;
  const selectedScenarios =
    rawSelection === undefined
      ? undefined
      : scenarioSelectionSchema.parse(scenarioNamesSchema.parse(JSON.parse(rawSelection)).sort());
  await mkdir(options.directory, { recursive: true });
  const eventsPath = join(options.directory, "events.jsonl");
  const before = await harnessDigest();
  await writeArtifact(eventsPath, "");
  // Each scenario resets the shared fixture database and starts its own
  // coverage window. Concurrent files would cross both boundaries.
  const filters = await Promise.all(
    options.paths.map(async (path) => {
      const absolute = resolve(CLIENT_ROOT, path);
      return (await stat(absolute)).isDirectory() ? `${absolute}${sep}` : absolute;
    }),
  );
  const instrumentedClient = !!options.left.bridge;
  const output = await command(
    [
      "nub",
      "exec",
      "vitest",
      "run",
      "--no-file-parallelism",
      ...(options.shard ? ["--shard", options.shard] : []),
      // Vitest can assign no files to a shard. Only an exact global selection
      // can distinguish a clean empty shard from missing scenario evidence.
      ...(options.shard && selectedScenarios ? ["--passWithNoTests"] : []),
      ...(instrumentedClient
        ? [`--execArgv=--import=${join(CLIENT_ROOT, "support/assurance/coverage-preload.ts")}`]
        : []),
      ...filters,
    ],
    {
      timeoutMs: options.timeoutMs ?? 1_800_000,
      env: {
        ...(options.referenceScope && {
          BETTER_AUTH_COMPAT_BACKEND: undefined,
          COMPAT_ASSURANCE_NODE_RUNTIME: options.referenceScope.node.runtime,
        }),
        COMPAT_ASSURANCE_WIRE_MUTATION: undefined,
        COMPAT_ASSURANCE_DISCOVER_WIRE: undefined,
        COMPAT_ASSURANCE_EXACT_STATUS: undefined,
        COMPAT_ASSURANCE_EXACT_HEADERS: undefined,
        COMPAT_ASSURANCE_EXACT_COOKIES: undefined,
        COMPAT_ASSURANCE_REPLAY: undefined,
        ...options.env,
        COMPAT_ASSURANCE_SCENARIOS: selectedScenarios && JSON.stringify(selectedScenarios),
        COMPAT_ASSURANCE_WEIGHTED_SHARDS: options.shard ? "1" : undefined,
        AUTH_BASE_URL_TS: localURL(options.left.url).origin,
        AUTH_BASE_URL_RUST: localURL(options.right.url).origin,
        COMPAT_COVERAGE: "0",
        BETTER_AUTH_UPDATE_CAPABILITIES: undefined,
        COMPAT_ASSURANCE_RUN_ID: options.runId,
        COMPAT_ASSURANCE_EVENTS: eventsPath,
        COMPAT_ASSURANCE_LEFT_BRIDGE: options.left.bridge,
        COMPAT_ASSURANCE_RIGHT_BRIDGE: options.right.bridge,
        COMPAT_ASSURANCE_CLIENT_WORKER: instrumentedClient ? "1" : undefined,
        COMPAT_ASSURANCE_ADAPTER_CALLBACKS:
          options.left.adapterCallbackEvidence && options.right.adapterCallbackEvidence
            ? "1"
            : undefined,
        COMPAT_ASSURANCE_INVENTORY: instrumentedClient ? options.left.inventoryPath : undefined,
        COMPAT_ASSURANCE_SOURCE_MUTATION_PATH: instrumentedClient
          ? options.right.sourceMutationPath
          : undefined,
        COMPAT_ASSURANCE_MUTATION_COUNTERS_ONLY: options.mutationCountersOnly ? "1" : undefined,
      },
    },
  );
  await writeArtifact(join(options.directory, "suite.log"), output.stdout + "\n" + output.stderr);
  const { entries, journalDigest, foreign } = await readSuiteJournal(eventsPath, options.runId);
  const errors: string[] = [];

  if (options.referenceScope && before !== options.referenceScope.harnessDigest) {
    errors.push("Harness does not match the recorded shared reference scope");
  }
  if ((await harnessDigest()) !== before) {
    errors.push("Harness changed during execution");
  }

  const { registered, outcomes } = entries;
  errors.push(...scenarioJournalErrors(registered, outcomes, selectedScenarios, options.shard));

  if (foreign) {
    errors.push("Stale or foreign run evidence");
  }

  const surfaceIds = new Set(options.inventory.surfaces.map((surface) => surface.id));
  const sourceIds = new Set(options.inventory.sources.map((source) => source.id));

  for (const outcome of outcomes) {
    for (const role of ["TS", "Rust"] as const) {
      const enabled =
        role === "TS" ? !!options.left.bridge : !!(options.right.bridge || outcome.sdkExport);

      if (!enabled) {
        continue;
      }

      const raw = outcome.coverage[role];

      if (!raw) {
        errors.push(`${outcome.name}: missing ${role} coverage acknowledgement`);
        continue;
      }

      const parsed = coverageSchema.safeParse(raw);

      if (!parsed.success) {
        errors.push(`${outcome.name}: invalid reference coverage`);
        continue;
      }

      const coverage = parsed.data;

      if (
        coverage.runId !== options.runId ||
        coverage.inventoryDigest !== options.inventory.digest ||
        coverage.version !== options.inventory.version ||
        coverage.scenario !== outcome.name ||
        Boolean(coverage.mutationCountersOnly) !== Boolean(options.mutationCountersOnly) ||
        coverage.loaded.length === 0 ||
        coverage.loaded.some((id) => !sourceIds.has(id))
      ) {
        errors.push(`${outcome.name}: wrong reference coverage provenance`);
      }

      if (!coverage.mutation && Object.keys(coverage.hits).some((id) => !surfaceIds.has(id))) {
        errors.push(`${outcome.name}: unrecognized coverage anchor`);
      }
    }
  }

  if (output.timedOut) {
    errors.push("Suite timed out; a timeout is never evidence of mutation detection");
  }

  if (output.code !== 0 && outcomes.every((outcome) => outcome.status === "passed")) {
    errors.push("Runner failed outside recorded compatibility scenarios");
  }

  const receipt = {
    runId: options.runId,
    inventoryDigest: options.inventory.digest,
    harnessDigest: before,
    paths: options.paths,
    ...(selectedScenarios && { selectedScenarios }),
    ...(options.shard ? { shard: options.shard } : {}),
    ...(options.referenceScope && {
      referenceScopeDigest: referenceScopeDigest(options.referenceScope),
    }),
    code: output.code,
    timedOut: output.timedOut,
    complete: errors.length === 0,
    errors,
  };

  for (const outcome of outcomes) {
    if (outcome.reproduction) {
      await writeJSON(
        join(options.directory, `replay-${outcomes.indexOf(outcome)}.json`),
        outcome.reproduction,
      );
    }
  }

  await writeJSON(join(options.directory, "suite.json"), { ...receipt, journalDigest });
  return { ...receipt, ...entries };
}
