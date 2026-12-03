import { AssertionError } from "node:assert";
import { isDeepStrictEqual } from "node:util";

import { z } from "zod";

import { assuranceEvent, assurancePhase } from "./evidence";
import { hasJsonBodyChange } from "./json-wire";
import type { WireMutation } from "./wire";

const receipt = {
  event: z.literal("wire-exact-json"),
  scenario: z.string().min(1),
  method: z.string().min(1),
  route: z.string().startsWith("/"),
  occurrence: z.string().min(1).optional(),
  actual: z.json(),
  expected: z.json(),
};
const exactJsonPayloadSchema = z
  .object({
    ...receipt,
    referenceMethod: z.string().min(1),
    referenceRoute: z.string().startsWith("/"),
  })
  .strict();
const exactJsonModelSchema = z.object({ ...receipt, model: z.literal(true) }).strict();
const run = { runId: z.string().min(1) };
export const exactJsonPairSchema = z.union([
  exactJsonPayloadSchema.extend(run),
  exactJsonModelSchema.extend(run),
]);

export type ExactJsonPair = z.infer<typeof exactJsonPairSchema>;
type ResponseOwner = Pick<ExactJsonPair, "scenario" | "method" | "route" | "occurrence">;
const capturedResponses = new WeakMap<Response, ResponseOwner>();

export function rememberExactJsonResponse(
  response: Response,
  method: string,
  route: string,
  occurrence?: string,
) {
  const phase = assurancePhase();
  if (phase?.label === "Rust" && process.env.COMPAT_ASSURANCE_EXACT_JSON === "1") {
    capturedResponses.set(response, {
      scenario: phase.name,
      method,
      route,
      ...(occurrence && { occurrence }),
    });
  }
}

export function openApiReferenceScript(page: string) {
  const script =
    /<script\s+id="api-reference"\s+type="application\/json">\s*([^]*?)\s*<\/script>/.exec(
      page,
    )?.[1];
  if (!script) throw new Error("reference must include a complete schema JSON script");
  return script;
}

function requireExactJson(actual: unknown, expected: unknown) {
  if (!isDeepStrictEqual(actual, expected)) {
    throw new AssertionError({ message: "Complete JSON response differs", actual, expected });
  }
}

/** Assert a complete JSON response against a model defined before issuing the request. */
export async function assertExactJsonModel(
  expected: z.input<typeof receipt.expected>,
  request: () => Promise<Response>,
) {
  const model = structuredClone(expected);
  const response = await request();
  const actual: unknown = await response.json();
  assertExactJsonModelPayload(response, actual, model);
  return actual;
}

/** Record an assertion against a model derived independently of the response. */
export function assertExactJsonModelPayload(
  response: Response,
  actual: unknown,
  model: z.input<typeof receipt.expected>,
) {
  requireExactJson(actual, model);
  const owner = capturedResponses.get(response);
  if (owner) {
    assuranceEvent(
      exactJsonModelSchema.parse({
        event: "wire-exact-json",
        ...owner,
        model: true,
        actual,
        expected: model,
      }),
    );
  }
}

export function exactJsonResponseOptions(status: number, model: z.input<typeof receipt.expected>) {
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      if (response.status !== status) {
        throw new AssertionError({
          message: "Response status differs",
          actual: response.status,
          expected: status,
        });
      }
      assertExactJsonModelPayload(response, await response.clone().json(), model);
    },
  };
}

/** Assert the complete JSON document without consuming the tested response. */
export async function assertExactJsonResponses(
  response: Response,
  reference: Response,
  referenceKind: "json" | "openapi-html" = "json",
) {
  const [actual, expected]: [unknown, unknown] = await Promise.all([
    response.clone().json(),
    referenceKind === "json"
      ? reference.json()
      : reference.text().then((page) => JSON.parse(openApiReferenceScript(page))),
  ]);
  requireExactJson(actual, expected);

  const owner = capturedResponses.get(response);
  const source = capturedResponses.get(reference);
  if (
    owner &&
    source &&
    owner.scenario === source.scenario &&
    (owner.route !== source.route || owner.method !== source.method)
  ) {
    const record = (
      target: ResponseOwner,
      baseline: ResponseOwner,
      actual: unknown,
      expected: unknown,
    ) =>
      assuranceEvent(
        exactJsonPayloadSchema.parse({
          event: "wire-exact-json",
          ...target,
          referenceMethod: baseline.method,
          referenceRoute: baseline.route,
          actual,
          expected,
        }),
      );
    record(owner, source, actual, expected);
    if (referenceKind === "json") record(source, owner, expected, actual);
  }
  return actual;
}

function requestKey(method: string, route: string) {
  return JSON.stringify([method, route]);
}

export function exactJsonDetections(
  candidates: readonly WireMutation[],
  pairs: readonly ExactJsonPair[],
  runId: string,
  passedScenarios: ReadonlySet<string>,
) {
  const mutationsByRequest = Map.groupBy(
    candidates.filter(
      (candidate) => candidate.operator === "drop-field" || candidate.operator === "change-value",
    ),
    ({ method, route }) => requestKey(method, route),
  );
  const detections = new Map<string, Set<string>>();
  for (const pair of pairs) {
    if (
      pair.runId !== runId ||
      ("referenceRoute" in pair &&
        pair.route === pair.referenceRoute &&
        pair.method === pair.referenceMethod) ||
      !passedScenarios.has(pair.scenario) ||
      !isDeepStrictEqual(pair.actual, pair.expected)
    ) {
      throw new Error("Exact JSON assertion has no matching clean scenario");
    }
    const mutations = mutationsByRequest.get(requestKey(pair.method, pair.route)) ?? [];
    for (const { id, operator, pointer, occurrence, scenario } of mutations) {
      if (operator !== "drop-field" && operator !== "change-value") continue;
      if (occurrence !== pair.occurrence || (occurrence && scenario !== pair.scenario)) continue;
      if (hasJsonBodyChange(pair.actual, { operator, pointer })) {
        // The clean assertion established that actual equals expected. A changed
        // JSON leaf or a removed field is sufficient to falsify that equality.
        const owners = detections.get(id) ?? new Set<string>();
        owners.add(pair.scenario);
        detections.set(id, owners);
      }
    }
  }
  return detections;
}
