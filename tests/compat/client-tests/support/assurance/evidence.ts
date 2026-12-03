import { AsyncLocalStorage } from "node:async_hooks";
import { appendFileSync, readFileSync } from "node:fs";

import { z } from "zod";

import { localURL } from "./common.ts";
import type { SdkExportReceipt } from "./sdk-export.ts";

export const coverageSchema = z
  .object({
    schemaVersion: z.literal(1),
    runId: z.string(),
    version: z.string(),
    inventoryDigest: z.string(),
    scenario: z.string(),
    hits: z.record(z.string(), z.number().int().nonnegative()),
    loaded: z.array(z.string()),
    mutation: z.string().nullable(),
    mutationHits: z.number().int().nonnegative(),
    mutationCountersOnly: z.literal(true).optional(),
  })
  .strict()
  .refine(
    ({ mutationCountersOnly, hits }) => !mutationCountersOnly || Object.keys(hits).length === 0,
    "Mutation-only coverage cannot contain branch or function hits",
  );

export type ScenarioCoverage = z.infer<typeof coverageSchema>;

export const pinnedTestSchema = z
  .object({
    id: z.string().min(1),
    sourceSha256: z.string().regex(/^[0-9a-f]{64}$/),
    snippetSha256: z.string().regex(/^[0-9a-f]{64}$/),
    rows: z.number().int().positive().optional(),
  })
  .strict();
export type PinnedTestEvidence = z.infer<typeof pinnedTestSchema>;
type TestExecutions = { proofs: PinnedTestEvidence[]; adapterCallbacks?: string };
const pinnedTestExecutions = new AsyncLocalStorage<TestExecutions>();

export async function collectPinnedTests<T>(work: () => Promise<T>) {
  const proofs: PinnedTestEvidence[] = [];
  const executions: TestExecutions = { proofs };
  const result = await pinnedTestExecutions.run(executions, work);
  if (new Set(proofs.map(({ id }) => id)).size !== proofs.length) {
    throw new Error("A paired scenario recorded the same upstream test more than once");
  }
  proofs.sort((left, right) => left.id.localeCompare(right.id));
  return {
    result,
    proofs: proofs.length ? proofs : undefined,
    adapterCallbacks: executions.adapterCallbacks,
  };
}

export function recordPinnedTest(proof: PinnedTestEvidence) {
  pinnedTestExecutions.getStore()?.proofs.push(proof);
}

export function recordAdapterCallbacks(receipt: string) {
  const executions = pinnedTestExecutions.getStore();
  if (!executions || executions.adapterCallbacks !== undefined) {
    throw new Error("Adapter callback receipt needs one paired scenario phase");
  }
  executions.adapterCallbacks = receipt;
}

/** Preserve the first failure in a stateful replay and retain later diagnostics. */
export class PinnedTestReplayError extends AggregateError {
  constructor(failures: readonly Error[], message: string) {
    super(failures, message, { cause: failures[0]?.cause });
  }
}

export type ScenarioOutcome = {
  name: string;
  file?: string;
  status: "passed" | "failed";
  failure?:
    | "comparison"
    | "assertion"
    | "model"
    | "invalid-sequence"
    | "scenario"
    | "infrastructure";
  signature?: string;
  paths?: string[];
  phase?: "TS" | "Rust";
  reproduction?: unknown;
  pinnedTests?: PinnedTestEvidence[];
  adapterCallbacks?: { TS: string; Rust: string };
  sdkExport?: SdkExportReceipt;
  coverage: Partial<Record<"TS" | "Rust", ScenarioCoverage>>;
};

let phase: { name: string; label: "TS" | "Rust" } | undefined;

export function setAssurancePhase(name: string, label: "TS" | "Rust") {
  phase = { name, label };
}

export function assurancePhase() {
  return phase;
}

type ClientScenarioRunner = <T>(
  role: "TS" | "Rust",
  scenario: string,
  work: () => Promise<T>,
  observe: (coverage: ScenarioCoverage) => void,
) => Promise<T>;

export function withClientCoverage<T>(
  role: "TS" | "Rust",
  scenario: string,
  work: () => Promise<T>,
  observe: (coverage: ScenarioCoverage) => void,
  captureCandidateSdk = false,
): Promise<T> {
  if (
    process.env.COMPAT_ASSURANCE_CLIENT_WORKER !== "1" ||
    (role === "Rust" && !process.env.COMPAT_ASSURANCE_RIGHT_BRIDGE && !captureCandidateSdk)
  ) {
    return work();
  }
  const runner = (globalThis as { __compatRunClientScenario?: ClientScenarioRunner })
    .__compatRunClientScenario;
  if (!runner) throw new Error("Missing SDK worker coverage preload");
  return runner(role, scenario, work, observe);
}

export function mergeScenarioCoverage(
  server: ScenarioCoverage,
  client: ScenarioCoverage,
): ScenarioCoverage {
  if (
    client.schemaVersion !== server.schemaVersion ||
    client.runId !== server.runId ||
    client.version !== server.version ||
    client.inventoryDigest !== server.inventoryDigest ||
    client.scenario !== server.scenario ||
    client.mutation !== server.mutation ||
    client.mutationCountersOnly !== server.mutationCountersOnly
  ) {
    throw new Error("SDK and server coverage have mismatched provenance");
  }
  const hits = { ...server.hits };
  for (const [id, count] of Object.entries(client.hits)) {
    hits[id] = (hits[id] ?? 0) + count;
  }
  return {
    ...server,
    hits,
    loaded: [...new Set([...server.loaded, ...client.loaded])].sort(),
    mutationHits: server.mutationHits + client.mutationHits,
  };
}

const bridgeSchema = z
  .object({
    runId: z.string(),
    inventoryDigest: z.string(),
    url: z.string(),
    token: z.string(),
  })
  .strict();

/** One append-only, run-owned journal. Failed scenarios never produce positive evidence. */
export function assuranceEvent(event: Record<string, unknown>) {
  const path = process.env.COMPAT_ASSURANCE_EVENTS;

  if (!path) {
    return;
  }

  if (!process.env.COMPAT_ASSURANCE_RUN_ID) {
    throw new Error("Assurance events require a run identity");
  }

  appendFileSync(
    path,
    JSON.stringify({ ...event, runId: process.env.COMPAT_ASSURANCE_RUN_ID }) + "\n",
    { mode: 0o600 },
  );
}

export async function scenarioCoverage(
  operation: "begin" | "end",
  label: "TS" | "Rust",
  scenario: string,
): Promise<ScenarioCoverage | undefined> {
  const path =
    process.env[label === "TS" ? "COMPAT_ASSURANCE_LEFT_BRIDGE" : "COMPAT_ASSURANCE_RIGHT_BRIDGE"];

  if (!path) {
    return;
  }

  const bridge = bridgeSchema.parse(JSON.parse(readFileSync(path, "utf8")));

  if (bridge.runId !== process.env.COMPAT_ASSURANCE_RUN_ID) {
    throw new Error("Stale assurance coverage bridge");
  }

  const url = new URL(`/${operation}`, localURL(bridge.url));
  const response = await fetch(url, {
    method: "POST",
    headers: {
      authorization: `Bearer ${bridge.token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ scenario }),
    signal: AbortSignal.timeout(15_000),
  });

  if (!response.ok) {
    throw new Error(`Reference coverage ${operation} failed: ${response.status}`);
  }

  const value: unknown = await response.json();

  if (operation === "begin") {
    return;
  }

  const coverage = coverageSchema.parse(value);

  if (
    coverage.runId !== bridge.runId ||
    coverage.inventoryDigest !== bridge.inventoryDigest ||
    coverage.scenario !== scenario
  ) {
    throw new Error("Reference coverage provenance mismatch");
  }

  return coverage;
}
