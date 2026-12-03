import { isDeepStrictEqual } from "node:util";

import { z } from "zod";

import { projectResponseCookies } from "../response-cookies";
import { assurancePhase } from "./evidence";
import type { SuiteResult } from "./processes";
import {
  cookieRemovalOperators,
  cookiesAfterRemoval,
  isApplicationWireHeader,
  isNamedWireCookie,
  responseWithoutHeader,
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
const requestObservation = z.object({ request: occurrence }).strict();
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
    reference: requestObservation,
    candidate: requestObservation,
  })
  .strict();
const cookiePair = z
  .object({
    event: z.literal("wire-exact-cookie"),
    scenario: z.string().min(1),
    operator: z.enum(cookieRemovalOperators),
    id: z.string().regex(/^wire:[0-9a-f]{24}$/),
    reference: requestObservation,
    candidate: requestObservation,
  })
  .strict();
const run = { runId: z.string().min(1) };
const statusReceipt = statusPair.extend(run);
const headerReceipt = headerPair.extend(run);
const cookieReceipt = cookiePair.extend(run);
export type ExactTransportPair =
  | z.infer<typeof statusPair>
  | z.infer<typeof headerPair>
  | z.infer<typeof cookiePair>;
type Occurrence = z.infer<typeof occurrence>;

const traced = new WeakMap<
  object,
  {
    request: Occurrence;
    phase: NonNullable<ReturnType<typeof assurancePhase>>;
    status?: number;
    removableHeaders?: ReadonlyMap<string, string>;
    cookiePolicy?: ReturnType<typeof observeCookiePolicy>;
  }
>();

export async function rememberTracedTransport(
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
      [...response.headers].filter(([name]) => isApplicationWireHeader(name)),
    );
    if (removableHeaders.has("content-type")) {
      const replacement = await responseWithoutHeader(response, "content-type");
      if (replacement.headers.has("content-type")) removableHeaders.delete("content-type");
    }
  }
  const cookiePolicy =
    process.env.COMPAT_ASSURANCE_EXACT_COOKIES === "1" && response.status >= 200
      ? observeCookiePolicy(response, body)
      : undefined;
  traced.set(trace, { request, phase, status, removableHeaders, cookiePolicy });
}

function observeCookiePolicy(response: Response, body: string) {
  const raw = response.headers.getSetCookie();
  const names = new Set(raw.map((header) => header.split("=", 1)[0]!).filter(isNamedWireCookie));
  if (!names.size) return;
  const before = projectResponseCookies(raw);
  const changes = [];
  for (const name of names) {
    for (const operator of cookieRemovalOperators) {
      const remaining = cookiesAfterRemoval(response, body, operator, name);
      if (!remaining) continue;
      const after = projectResponseCookies(remaining);
      const scopes = Object.keys(before).filter(
        (scope) =>
          scope.startsWith(`${name};`) &&
          (operator === "drop-cookie"
            ? !Object.hasOwn(after, scope)
            : before[scope]?.httpOnly === true && after[scope]?.httpOnly === false),
      );
      if (scopes.length) changes.push({ name, operator, scopes });
    }
  }
  return { before, changes };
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
  presenceOnly?: true,
): z.infer<typeof headerPair> | undefined {
  const pair = pairedTraces(scenario, referenceTrace, candidateTrace);
  if (
    !pair ||
    pair.reference.removableHeaders?.get(header) !== comparedReference ||
    pair.candidate.removableHeaders?.get(header) !== comparedCandidate ||
    (presenceOnly
      ? header !== "location" && header !== "content-location"
      : comparedReference !== comparedCandidate)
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

export function pairedTracedCookies(
  scenario: string,
  referenceTrace: object,
  candidateTrace: object,
  comparedReference: Record<string, unknown>,
  comparedCandidate: Record<string, unknown>,
  comparedHttpOnly: (scope: string) => boolean,
): z.infer<typeof cookiePair>[] {
  const pair = pairedTraces(scenario, referenceTrace, candidateTrace);
  const reference = pair?.reference.cookiePolicy;
  const candidate = pair?.candidate.cookiePolicy;
  if (
    !pair ||
    !reference ||
    !candidate ||
    !isDeepStrictEqual(reference.before, comparedReference) ||
    !isDeepStrictEqual(candidate.before, comparedCandidate)
  ) {
    return [];
  }
  const receipts: z.infer<typeof cookiePair>[] = [];
  for (const { name, operator, scopes } of candidate.changes) {
    const counterpart = reference.changes.find(
      (change) => change.name === name && change.operator === operator,
    );
    if (
      !scopes.some(
        (scope) =>
          counterpart?.scopes.includes(scope) &&
          (operator === "drop-cookie" || comparedHttpOnly(scope)),
      )
    )
      continue;

    // Use the existing target ID so the receipt carries no cookie or scope strings.
    receipts.push({
      event: "wire-exact-cookie",
      scenario,
      operator,
      id: wireMutationId({ ...pair.candidate.request, scenario, operator, pointer: [name] }),
      reference: { request: pair.reference.request },
      candidate: { request: pair.candidate.request },
    });
  }
  return receipts;
}

type TransportSuite = Pick<
  SuiteResult,
  "runId" | "outcomes" | "exactStatusPairs" | "exactHeaderPairs" | "exactCookiePairs"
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
    ...(suite.exactCookiePairs ?? []).map((pair) => cookieReceipt.parse(pair)),
  ];
  for (const pair of pairs) {
    const { scenario, candidate, reference } = pair;
    const request = occurrenceKey(candidate.request);
    const pointer =
      pair.event === "wire-exact-header"
        ? pair.header
        : pair.event === "wire-exact-cookie"
          ? [pair.operator, pair.id]
          : undefined;
    const key = JSON.stringify([pair.event, scenario, request, pointer]);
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
  const candidateById = new Map(
    candidates
      .filter(({ operator, pointer }) => {
        if (operator === "change-status") return pointer.length === 0;
        if (pointer.length !== 1) return false;
        if (operator === "drop-header") return true;
        return (
          (operator === "drop-cookie" || operator === "drop-http-only") &&
          isNamedWireCookie(pointer[0]!)
        );
      })
      .map((candidate) => [candidate.id, candidate]),
  );
  const detections = {
    status: new Map<string, Set<string>>(),
    headers: new Map<string, Set<string>>(),
    cookies: new Map<string, Set<string>>(),
  };
  for (const [proof, pair] of provedOccurrences(baseline)) {
    if (!confirmed.has(proof) || (attached && !attached.has(proof))) continue;
    const request = pair.candidate.request;
    const scenario = pair.scenario;
    const operator =
      pair.event === "wire-exact-status"
        ? "change-status"
        : pair.event === "wire-exact-header"
          ? "drop-header"
          : pair.operator;
    const pointer =
      pair.event === "wire-exact-status"
        ? []
        : pair.event === "wire-exact-header"
          ? [pair.header]
          : candidateById.get(pair.id)?.pointer;
    if (!pointer) continue;
    const id = wireMutationId({ ...request, scenario, operator, pointer });
    if (
      candidateById.get(id)?.operator !== operator ||
      (pair.event === "wire-exact-cookie" && pair.id !== id)
    )
      continue;
    const family =
      pair.event === "wire-exact-status"
        ? detections.status
        : pair.event === "wire-exact-header"
          ? detections.headers
          : detections.cookies;
    const owners = family.get(id) ?? new Set<string>();
    owners.add(pair.scenario);
    family.set(id, owners);
  }
  return detections;
}
