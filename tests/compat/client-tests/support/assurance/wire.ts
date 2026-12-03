import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync } from "node:fs";

import { z } from "zod";

import { digest } from "./common";
import { assuranceEvent, assurancePhase } from "./evidence";
import { rememberExactJsonResponse } from "./exact-json";
import { mutateJsonBody } from "./json-wire";

export type WireRequestTarget = {
  method: string;
  route: string;
  occurrence?: string;
};

type WireTarget = WireRequestTarget & {
  operator: string;
  pointer: string[];
  scenario: string;
};

export function wireMutationId({
  method,
  route,
  operator,
  pointer,
  scenario,
  occurrence,
}: WireTarget) {
  const identity = occurrence
    ? [method, route, operator, pointer, scenario, occurrence]
    : [method, route, operator, pointer];
  return `wire:${digest(JSON.stringify(identity)).slice(0, 24)}`;
}

export const wireOccurrenceSchema = z.string().regex(/^[a-z][a-z0-9-]*$/);
export const cookieRemovalOperators = ["drop-cookie", "drop-http-only"] as const;
type CookieRemovalOperator = (typeof cookieRemovalOperators)[number];
const multiSessionCookieSlot = "<multi-session-cookie>";

export const pendingWireCookieSchema = z
  .object({
    method: z.string().regex(/^[A-Z]+$/),
    route: z.string().regex(/^\/(?:__test\/profiles\/[a-z0-9-]+\/)?api\/auth\/[^?#]+$/),
    scenario: z.string().min(1),
    occurrence: wireOccurrenceSchema.optional(),
    operator: z.enum(cookieRemovalOperators),
    ordinal: z.int().positive(),
  })
  .strict();
export type PendingWireCookie = z.infer<typeof pendingWireCookieSchema>;

export const wireMutationSchema = z
  .object({
    id: z.string().regex(/^wire:[0-9a-f]{24}$/),
    kind: z.literal("wire"),
    route: z.string(),
    method: z.string(),
    operator: z.enum([
      "drop-field",
      "change-value",
      "drop-header",
      "drop-cookie",
      "drop-http-only",
      "change-status",
    ]),
    pointer: z.array(z.string()),
    scenario: z.string(),
    occurrence: wireOccurrenceSchema.optional(),
  })
  .strict()
  .refine(
    (value) => value.id === wireMutationId(value),
    "Wire mutation identity does not match its target",
  )
  .refine(
    ({ operator, pointer, occurrence }) =>
      (operator !== "drop-cookie" && operator !== "drop-http-only") ||
      (pointer.length === 1 &&
        (isNamedWireCookie(pointer[0]!) || (occurrence && pointer[0] === multiSessionCookieSlot))),
    "Cookie replay requires a stable name or a bound multi-session slot",
  );

export type WireMutation = z.infer<typeof wireMutationSchema>;

const configuredPath = process.env.COMPAT_ASSURANCE_WIRE_MUTATION;

const configured = configuredPath
  ? wireMutationSchema.parse(JSON.parse(readFileSync(configuredPath, "utf8")))
  : undefined;

const discovered = new Set<string>();
const redactedCookieFingerprints = new Map<string, Set<string>>();

function discoverPendingCookie(target: Omit<PendingWireCookie, "ordinal">, name: string) {
  const key = JSON.stringify([
    target.method,
    target.route,
    target.scenario,
    target.occurrence,
    target.operator,
  ]);
  const fingerprint = digest(name);
  const names = redactedCookieFingerprints.get(key) ?? new Set<string>();
  if (names.has(fingerprint)) return;
  names.add(fingerprint);
  redactedCookieFingerprints.set(key, names);
  // Ordinals preserve the count without recording an identifier derived from the name.
  assuranceEvent({ event: "wire-pending-cookie", target: { ...target, ordinal: names.size } });
}

const boundRequests = new AsyncLocalStorage<{
  actual: string;
  method: string;
  route: string;
  occurrence: string;
  multiSessionCookie?: true;
  observed: boolean;
}>();
const observedOccurrences = new Set<string>();

/** Give one witnessed request a stable target when a fixture creates a fresh resource ID. */
export async function withWireOccurrence<T>(
  actual: URL,
  method: string,
  route: string,
  occurrence: string,
  send: () => Promise<T>,
  multiSessionCookie?: true,
) {
  const phase = assurancePhase();
  if (!phase) return send();
  const key = JSON.stringify([phase.name, phase.label, method, route, occurrence]);
  if (observedOccurrences.has(key) || boundRequests.getStore()) {
    throw new Error("Wire occurrence was bound more than once in the same scenario");
  }
  observedOccurrences.add(key);
  const binding = {
    actual: actual.href,
    method,
    route,
    occurrence,
    multiSessionCookie,
    observed: false,
  };
  const response = await boundRequests.run(binding, send);
  if (!binding.observed) throw new Error("Bound wire occurrence did not issue its request");
  return response;
}

/** Bind only the multi-session cookie on this request. Other targets keep their route identity. */
export function withMultiSessionCookieOccurrence<T>(
  actual: URL,
  occurrence: string,
  send: () => Promise<T>,
) {
  return withWireOccurrence(actual, "POST", actual.pathname, occurrence, send, true);
}

const routes = (
  JSON.parse(readFileSync(new URL("../../../capabilities.json", import.meta.url), "utf8")) as {
    capabilities: { route: string }[];
  }
).capabilities.map((entry) => entry.route);

function routeFor(request: Request): string | undefined {
  const path = new URL(request.url).pathname;
  const prefix = path.match(/^(?:\/__test\/profiles\/[a-z0-9-]+)?\/api\/auth(?=\/)/)?.[0];

  if (!prefix) {
    return;
  }

  const endpoint = path.slice(prefix.length);
  const pattern =
    routes
      .find((route) => {
        const [method, pathname] = route.split(" ");
        return (
          method === request.method &&
          pathname?.split("/").length === endpoint.split("/").length &&
          pathname
            .split("/")
            .every((part, index) => part === "{}" || part === endpoint.split("/")[index])
        );
      })
      ?.split(" ")[1] ?? endpoint;
  return prefix + pattern;
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

const transportHeaders = new Set([
  "date",
  "server",
  "connection",
  "keep-alive",
  "content-length",
  "transfer-encoding",
  "set-cookie",
]);

export function isApplicationWireHeader(name: string): boolean {
  return /^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(name) && !transportHeaders.has(name);
}

function resolveWireRequest(request: Request): WireRequestTarget | undefined {
  const phase = assurancePhase();
  const binding = boundRequests.getStore();
  if (binding) {
    if (binding.observed || request.method !== binding.method || request.url !== binding.actual) {
      throw new Error("Bound wire occurrence must issue exactly its witnessed request");
    }
    binding.observed = true;
    if (
      phase &&
      (process.env.COMPAT_ASSURANCE_DISCOVER_WIRE === "1" ||
        process.env.COMPAT_ASSURANCE_EXACT_JSON === "1")
    ) {
      assuranceEvent({
        event: "wire-occurrence",
        scenario: phase.name,
        phase: phase.label,
        method: binding.method,
        route: binding.route,
        occurrence: binding.occurrence,
        concretePath: new URL(request.url).pathname,
      });
    }
    return {
      method: binding.method,
      route: binding.route,
      ...(!binding.multiSessionCookie && { occurrence: binding.occurrence }),
    };
  }
  const route = routeFor(request);
  if (route) return { method: request.method, route };
}

/** Discover mutation targets from actual oracle responses, never from assertions. */
export async function mutateTransport(
  request: Request,
  response: Response,
  observeTarget?: (target: WireRequestTarget) => void,
): Promise<Response> {
  const target = resolveWireRequest(request);
  if (!target) return response;
  const { method, route, occurrence } = target;
  observeTarget?.(target);
  rememberExactJsonResponse(response, method, route, occurrence);

  const phase = assurancePhase();
  if (!phase || (!configured && process.env.COMPAT_ASSURANCE_DISCOVER_WIRE !== "1")) {
    return response;
  }

  const binding = boundRequests.getStore();
  const cookieTarget = binding?.multiSessionCookie && { ...target, occurrence: binding.occurrence };
  const operator = configured?.operator;
  const slot =
    (operator === "drop-cookie" || operator === "drop-http-only") &&
    configured?.pointer[0] === multiSessionCookieSlot;
  const replayTarget = slot ? cookieTarget : target;
  const isDiscovery = process.env.COMPAT_ASSURANCE_DISCOVER_WIRE === "1" && phase.label === "TS";
  const active =
    configured &&
    replayTarget &&
    phase.label === "Rust" &&
    configured.route === route &&
    configured.method === method &&
    configured.occurrence === replayTarget.occurrence &&
    (!replayTarget.occurrence || configured.scenario === phase.name);

  if (!isDiscovery && !active) {
    return response;
  }

  if (active && configured.operator === "drop-header") {
    const name = configured.pointer[0]!;
    const replacement = await responseWithoutHeader(response, name);
    recordWireMutation(
      configured,
      phase.name,
      response.headers.has(name) && !replacement.headers.has(name),
    );
    return replacement;
  }

  const cookies = response.headers.getSetCookie();
  const multiSessionCookies = cookieTarget
    ? cookies.filter((raw) => {
        const name = raw.split("=", 1)[0]!;
        return /^[a-z0-9!#$%&'*+.^_`|~-]+_multi-[a-z0-9!#$%&'*+.^_`|~-]+$/i.test(name);
      })
    : [];
  // A named step can replay just one observed cookie. Ambiguous slots stay pending.
  const boundCookie = multiSessionCookies.length === 1 ? multiSessionCookies[0] : undefined;
  if (active && slot) {
    if (!boundCookie) {
      recordWireMutation(configured, phase.name, false);
      return response;
    }
    const name = boundCookie.split("=", 1)[0]!;
    const headers = new Headers(response.headers);
    if (!mutateCookies(headers, operator, name)) {
      recordWireMutation(configured, phase.name, false);
      return response;
    }
    const replacement = await responseWithHeaders(response, headers);
    const after = replacement.headers.getSetCookie();
    recordWireMutation(configured, phase.name, !after.includes(boundCookie));
    return replacement;
  }

  const text = await response.clone().text();
  let body: unknown;
  let json = true;

  try {
    body = JSON.parse(text);
  } catch {
    body = text;
    json = false;
  }

  const discover = (operator: WireMutation["operator"], pointer: string[], request = target) => {
    const mutation = { ...request, operator, pointer, scenario: phase.name };
    const id = wireMutationId(mutation);

    if (discovered.has(id)) {
      return;
    }

    discovered.add(id);
    const candidate: WireMutation = {
      ...mutation,
      id,
      kind: "wire",
    };
    assuranceEvent({ event: "wire-candidate", candidate });
  };

  if (isDiscovery) {
    discover("change-status", []);

    for (const name of response.headers.keys()) {
      if (isApplicationWireHeader(name)) {
        discover("drop-header", [name]);
      }
    }

    for (const raw of cookies) {
      const name = raw.split("=", 1)[0]!;
      const operators = /;\s*httponly(?:;|$)/i.test(raw)
        ? cookieRemovalOperators
        : (["drop-cookie"] as const);
      for (const operator of operators) {
        if (isNamedWireCookie(name)) {
          discover(operator, [name]);
        } else if (cookieTarget && raw === boundCookie) {
          discover(operator, [multiSessionCookieSlot], cookieTarget);
        } else {
          discoverPendingCookie({ ...target, scenario: phase.name, operator }, name);
        }
      }
    }

    function walk(value: unknown, path: string[]) {
      if (record(value)) {
        for (const key of Object.keys(value)) {
          discover("drop-field", [...path, key]);
          walk(value[key], [...path, key]);
        }
      } else {
        discover("change-value", path);
      }
    }

    if (json) {
      walk(body, []);
    } else if (text) {
      discover("change-value", []);
    }
  }

  if (!active || !configured) {
    return response;
  }

  const headers = new Headers(response.headers);
  let changed = false;
  let status = response.status;
  let output = text;

  if (configured.operator === "change-status") {
    status = response.status === 200 ? 400 : 200;
    changed = true;
  } else if (configured.operator === "drop-cookie" || configured.operator === "drop-http-only") {
    changed = mutateCookies(headers, configured.operator, configured.pointer[0]!);
  } else if (!json && configured.operator === "change-value" && configured.pointer.length === 0) {
    output = `${text}__assurance_mutation`;
    changed = true;
  } else if (
    json &&
    (configured.operator === "drop-field" || configured.operator === "change-value")
  ) {
    const mutation = mutateJsonBody(body, {
      operator: configured.operator,
      pointer: configured.pointer,
    });
    if (mutation.changed) {
      changed = true;
      output = JSON.stringify(mutation.value);
    }
  }

  recordWireMutation(configured, phase.name, changed);

  if (!changed) {
    return response;
  }

  return reconstructResponse(response, headers, status, output);
}

function recordWireMutation(target: WireMutation, scenario: string, changed: boolean) {
  assuranceEvent({
    event: "wire-receipt",
    id: target.id,
    scenario,
    route: target.route,
    operator: target.operator,
    pointer: target.pointer,
    changed,
  });
}

export function isNamedWireCookie(name: string): boolean {
  // Multi-session names embed the issued credential after the marker.
  return /^[a-z0-9!#$%&'*+.^_`|~-]+$/i.test(name) && !/_multi-/i.test(name);
}

function mutateCookies(headers: Headers, operator: CookieRemovalOperator, name: string) {
  let changed = false;
  const cookies = headers.getSetCookie();
  headers.delete("set-cookie");
  for (const cookie of cookies) {
    if (cookie.startsWith(`${name}=`)) {
      if (operator === "drop-cookie") {
        changed = true;
        continue;
      }

      const next = cookie.replace(/;\s*httponly(?=;|$)/gi, "");
      changed ||= next !== cookie;
      headers.append("set-cookie", next);
    } else {
      headers.append("set-cookie", cookie);
    }
  }
  return changed;
}

/** Apply exactly the replayed removal to one pristine response without logging it. */
export function cookiesAfterRemoval(
  response: Response,
  body: string,
  operator: CookieRemovalOperator,
  name: string,
): string[] | undefined {
  const headers = new Headers(response.headers);
  if (!mutateCookies(headers, operator, name)) return;
  return reconstructResponse(response, headers, response.status, body).headers.getSetCookie();
}

/** Remove a header without decoding the Fetch body or inferring a new media type. */
export async function responseWithoutHeader(response: Response, name: string): Promise<Response> {
  if (!response.headers.has(name)) return response;
  const headers = new Headers(response.headers);
  headers.delete(name);
  return responseWithHeaders(response, headers);
}

async function responseWithHeaders(response: Response, headers: Headers): Promise<Response> {
  const bytes =
    response.body === null ? null : new Uint8Array(await response.clone().arrayBuffer());
  return reconstructResponse(response, headers, response.status, bytes, { preserveFraming: true });
}

function reconstructResponse(
  response: Response,
  headers: Headers,
  status: number,
  output: BodyInit | null,
  { preserveFraming = false } = {},
): Response {
  if (!preserveFraming) {
    headers.delete("content-length");
    headers.delete("transfer-encoding");
  }
  const replacement = new Response([204, 205, 304].includes(status) ? null : output, {
    status,
    headers,
    ...(status === response.status ? { statusText: response.statusText } : {}),
  });

  for (const name of ["url", "redirected", "type"] as const) {
    Object.defineProperty(replacement, name, {
      value: response[name],
      configurable: true,
    });
  }

  const clone = replacement.clone.bind(replacement);
  replacement.clone = () => {
    const copy = clone();
    for (const name of ["url", "redirected", "type"] as const) {
      Object.defineProperty(copy, name, {
        value: response[name],
        configurable: true,
      });
    }
    return copy;
  };
  return replacement;
}
