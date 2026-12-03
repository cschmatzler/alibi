import { z } from "zod";

import { assurancePhase } from "./evidence";
import type { SuiteResult } from "./processes";
import {
  contentTypeAfterRemoval,
  isApplicationWireHeader,
  wireMutationId,
  wireOccurrenceSchema,
  type WireMutation,
} from "./wire";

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
const statusObservation = z
  .object({ request: occurrence, status: z.int().min(100).max(599) })
  .strict();
const headerObservation = z.object({ request: occurrence }).strict();
const statusPair = z
  .object({
    event: z.literal("wire-exact-status"),
    scenario: z.string().min(1),
    reference: statusObservation,
    candidate: statusObservation,
  })
  .strict();
const headerPair = z
  .object({
    event: z.literal("wire-exact-header"),
    scenario: z.string().min(1),
    header: z.string().refine(isApplicationWireHeader),
    reference: headerObservation,
    candidate: headerObservation,
  })
  .strict();
const run = { runId: z.string().min(1) };
const statusReceipt = statusPair.extend(run);
const headerReceipt = headerPair.extend(run);
export type ExactTransportPair = z.infer<typeof statusPair> | z.infer<typeof headerPair>;
type Occurrence = z.infer<typeof occurrence>;

const traced = new WeakMap<
  object,
  {
    request: Occurrence;
    phase: NonNullable<ReturnType<typeof assurancePhase>>;
    status?: number;
    removableHeaders?: ReadonlyMap<string, string>;
  }
>();

export function rememberTracedTransport(
  trace: object,
  request: Occurrence,
  response: Response,
  body: string,
) {
  const phase = assurancePhase();
  if (!phase) return;
  const status =
    process.env.COMPAT_ASSURANCE_EXACT_STATUS === "1" && response.status >= 100
      ? response.status
      : undefined;
  let removableHeaders: Map<string, string> | undefined;
  if (process.env.COMPAT_ASSURANCE_EXACT_HEADERS === "1" && response.status >= 200) {
    removableHeaders = new Map(
      [...response.headers].filter(
        ([name, value]) =>
          isApplicationWireHeader(name) &&
          (name !== "content-type" || contentTypeAfterRemoval(response, body) !== value),
      ),
    );
  }
  traced.set(trace, { request, phase, status, removableHeaders });
}

function occurrenceKey({ actor, dispatch, method, route, redirectHop, occurrence }: Occurrence) {
  return JSON.stringify([actor, dispatch, method, route, redirectHop, occurrence]);
}

function pairedTraces(scenario: string, referenceTrace: object, candidateTrace: object) {
  const reference = traced.get(referenceTrace);
  const candidate = traced.get(candidateTrace);
  if (
    reference?.phase.label !== "TS" ||
    candidate?.phase.label !== "Rust" ||
    reference.phase.name !== scenario ||
    candidate.phase.name !== scenario ||
    occurrenceKey(reference.request) !== occurrenceKey(candidate.request)
  ) {
    return;
  }
  return { reference, candidate };
}

export function pairedTracedStatus(
  scenario: string,
  referenceTrace: object,
  candidateTrace: object,
  comparedReference: number,
  comparedCandidate: number,
): z.infer<typeof statusPair> | undefined {
  const pair = pairedTraces(scenario, referenceTrace, candidateTrace);
  if (
    !pair ||
    pair.reference.status !== comparedReference ||
    pair.candidate.status !== comparedCandidate ||
    comparedReference !== comparedCandidate
  ) {
    return;
  }
  return {
    event: "wire-exact-status",
    scenario,
    reference: { request: pair.reference.request, status: comparedReference },
    candidate: { request: pair.candidate.request, status: comparedCandidate },
  };
}

export function pairedTracedHeader(
  scenario: string,
  referenceTrace: object,
  candidateTrace: object,
  header: string,
  comparedReference: string,
  comparedCandidate: string,
): z.infer<typeof headerPair> | undefined {
  const pair = pairedTraces(scenario, referenceTrace, candidateTrace);
  if (
    !pair ||
    pair.reference.removableHeaders?.get(header) !== comparedReference ||
    pair.candidate.removableHeaders?.get(header) !== comparedCandidate ||
    comparedReference !== comparedCandidate
  ) {
    return;
  }

  // The trace gate and effective removal were checked in memory. Journal only their identity.
  return {
    event: "wire-exact-header",
    scenario,
    header,
    reference: { request: pair.reference.request },
    candidate: { request: pair.candidate.request },
  };
}

type TransportSuite = Pick<
  SuiteResult,
  "runId" | "outcomes" | "exactStatusPairs" | "exactHeaderPairs"
>;

function provedOccurrences(suite: TransportSuite) {
  const passed = new Set(
    suite.outcomes.filter(({ status }) => status === "passed").map(({ name }) => name),
  );
  const occurrences = new Set<string>();
  const proofs = new Map<string, ExactTransportPair>();
  const pairs = [
    ...(suite.exactStatusPairs ?? []).map((pair) => statusReceipt.parse(pair)),
    ...(suite.exactHeaderPairs ?? []).map((pair) => headerReceipt.parse(pair)),
  ];
  for (const pair of pairs) {
    const { scenario, candidate, reference } = pair;
    const request = occurrenceKey(candidate.request);
    const header = pair.event === "wire-exact-header" ? pair.header : undefined;
    const key = JSON.stringify([pair.event, scenario, request, header]);
    const status = pair.event === "wire-exact-status" ? pair.candidate.status : undefined;
    if (
      pair.runId !== suite.runId ||
      !passed.has(scenario) ||
      occurrences.has(key) ||
      request !== occurrenceKey(reference.request) ||
      (pair.event === "wire-exact-status" && status !== pair.reference.status)
    ) {
      throw new Error("Exact transport assertion has no matching clean request occurrence");
    }
    occurrences.add(key);
    proofs.set(JSON.stringify([key, status]), pair);
  }
  return proofs;
}

/** Credit a literal gate repeated on the same request in each pristine suite. */
export function confirmedExactTransportDetections(
  candidates: readonly WireMutation[],
  baseline: TransportSuite,
  confirmation: TransportSuite,
  managed?: TransportSuite,
) {
  const confirmed = provedOccurrences(confirmation);
  const attached = managed && provedOccurrences(managed);
  const candidateIds = new Set(
    candidates
      .filter(
        ({ operator, pointer }) =>
          (operator === "change-status" && pointer.length === 0) ||
          (operator === "drop-header" && pointer.length === 1),
      )
      .map(({ id }) => id),
  );
  const detections = {
    status: new Map<string, Set<string>>(),
    headers: new Map<string, Set<string>>(),
  };
  for (const [proof, pair] of provedOccurrences(baseline)) {
    if (!confirmed.has(proof) || (attached && !attached.has(proof))) continue;
    const status = pair.event === "wire-exact-status";
    const id = wireMutationId({
      ...pair.candidate.request,
      scenario: pair.scenario,
      operator: status ? "change-status" : "drop-header",
      pointer: status ? [] : [pair.header],
    });
    if (!candidateIds.has(id)) continue;
    const family = status ? detections.status : detections.headers;
    const owners = family.get(id) ?? new Set<string>();
    owners.add(pair.scenario);
    family.set(id, owners);
  }
  return detections;
}
