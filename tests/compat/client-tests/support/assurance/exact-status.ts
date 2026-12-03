import { z } from "zod";

import { assurancePhase } from "./evidence";
import type { SuiteResult } from "./processes";
import { wireMutationId, wireOccurrenceSchema, type WireMutation } from "./wire";

const occurrence = z
  .object({
    actor: z.string().min(1),
    dispatch: z.int().nonnegative(),
    method: z.string().regex(/^[A-Z]+$/),
    route: z.string().regex(/^\/(?:__test\/profiles\/[a-z0-9-]+\/)?api\/auth\/[^?#]+$/),
    redirectHop: z.int().min(0).max(10),
    occurrence: wireOccurrenceSchema.optional(),
  })
  .strict();
const observation = z.object({ request: occurrence, status: z.int().min(100).max(599) }).strict();
const statusPair = z
  .object({
    event: z.literal("wire-exact-status"),
    scenario: z.string().min(1),
    reference: observation,
    candidate: observation,
  })
  .strict();
const statusReceipt = statusPair.extend({ runId: z.string().min(1) });
type StatusPair = z.infer<typeof statusPair>;
type StatusObservation = z.infer<typeof observation>;
type Occurrence = z.infer<typeof occurrence>;

const traced = new WeakMap<
  object,
  StatusObservation & { phase: NonNullable<ReturnType<typeof assurancePhase>> }
>();

export function rememberTracedStatus(trace: object, request: Occurrence, response: Response) {
  const phase = assurancePhase();
  if (phase && process.env.COMPAT_ASSURANCE_EXACT_STATUS === "1" && response.status >= 100) {
    traced.set(trace, { request, status: response.status, phase });
  }
}

function occurrenceKey({ actor, dispatch, method, route, redirectHop, occurrence }: Occurrence) {
  return JSON.stringify([actor, dispatch, method, route, redirectHop, occurrence]);
}

export function pairedTracedStatus(
  scenario: string,
  referenceTrace: object,
  candidateTrace: object,
  comparedReference: number,
  comparedCandidate: number,
): StatusPair | undefined {
  const reference = traced.get(referenceTrace);
  const candidate = traced.get(candidateTrace);
  if (
    reference?.phase.label !== "TS" ||
    candidate?.phase.label !== "Rust" ||
    reference.phase.name !== scenario ||
    candidate.phase.name !== scenario ||
    reference.status !== comparedReference ||
    candidate.status !== comparedCandidate ||
    reference.status !== candidate.status ||
    occurrenceKey(reference.request) !== occurrenceKey(candidate.request)
  ) {
    return;
  }
  return {
    event: "wire-exact-status",
    scenario,
    reference: { request: reference.request, status: reference.status },
    candidate: { request: candidate.request, status: candidate.status },
  };
}

type StatusSuite = Pick<SuiteResult, "runId" | "outcomes" | "exactStatusPairs">;

function provedOccurrences(suite: StatusSuite) {
  const passed = new Set(
    suite.outcomes.filter(({ status }) => status === "passed").map(({ name }) => name),
  );
  const occurrences = new Set<string>();
  const proofs = new Map<string, StatusPair>();
  for (const raw of suite.exactStatusPairs ?? []) {
    const pair = statusReceipt.parse(raw);
    const { scenario, candidate, reference } = pair;
    const request = occurrenceKey(candidate.request);
    const key = JSON.stringify([scenario, request]);
    if (
      pair.runId !== suite.runId ||
      !passed.has(scenario) ||
      occurrences.has(key) ||
      request !== occurrenceKey(reference.request) ||
      candidate.status !== reference.status
    ) {
      throw new Error("Exact status assertion has no matching clean request occurrence");
    }
    occurrences.add(key);
    proofs.set(JSON.stringify([key, candidate.status]), pair);
  }
  return proofs;
}

/** Credit a literal status gate repeated on the same request in each pristine suite. */
export function confirmedExactStatusDetections(
  candidates: readonly WireMutation[],
  baseline: StatusSuite,
  confirmation: StatusSuite,
  managed?: StatusSuite,
) {
  const confirmed = provedOccurrences(confirmation);
  const attached = managed && provedOccurrences(managed);
  const statusIds = new Set(
    candidates
      .filter(({ operator, pointer }) => operator === "change-status" && !pointer.length)
      .map(({ id }) => id),
  );
  const detections = new Map<string, Set<string>>();
  for (const [
    proof,
    {
      candidate: { request },
      scenario,
    },
  ] of provedOccurrences(baseline)) {
    if (!confirmed.has(proof) || (attached && !attached.has(proof))) continue;
    const id = wireMutationId({ ...request, scenario, operator: "change-status", pointer: [] });
    if (!statusIds.has(id)) continue;
    const owners = detections.get(id) ?? new Set<string>();
    owners.add(scenario);
    detections.set(id, owners);
  }
  return detections;
}
