import { decodeBasicCredentials, encodeBasicCredentials } from "@better-auth/core/oauth2";

export type ClockInput =
  | { kind: "undefined" | "nan" }
  | { kind: "date"; millis: number }
  | { kind: "json"; value: unknown };

type Pairs = [string, string][];
export type OAuthRequestProbe =
  | { operation: "query" | "removeMaxAge"; pairs: Pairs }
  | { operation: "removePrompt"; pairs: Pairs; prompt: string }
  | { operation: "issuedAt"; query: string }
  | { operation: "fresh"; value: ClockInput; issuedAt: number | null }
  | { operation: "normalize" | "authTime"; value: ClockInput }
  | { operation: "encodeBasic"; id: string; secret: string }
  | { operation: "decodeBasic"; header: string };

function fromClock(input: ClockInput) {
  switch (input.kind) {
    case "nan":
      return NaN;
    case "undefined":
      return undefined;
    case "date":
      return new Date(input.millis);
    case "json":
      return input.value;
  }
}

function clockResult(value: Date | null | undefined) {
  if (!value) return null;
  const millis = value.getTime();
  return Number.isNaN(millis) ? "invalid-date" : millis;
}

export async function publishedOAuthRequestValues() {
  const entry = import.meta.resolve("@better-auth/oauth-provider");
  const values = new URL("./resource-challenge-C6hgNsuG.mjs", entry).href;
  const signedQueries = new URL("./version-haXg_oE7.mjs", entry).href;
  const [shapes, signatures] = await Promise.all([
    import(/* @vite-ignore */ values) as Promise<{
      F: (value: unknown) => Date | undefined;
      L: (params: URLSearchParams) => Record<string, string | string[]>;
      M: (params: URLSearchParams) => URLSearchParams;
      N: (params: URLSearchParams, prompt: string) => URLSearchParams;
      O: (value: unknown) => Date | undefined;
      T: (value: unknown, issuedAt?: Date) => boolean;
    }>,
    import(/* @vite-ignore */ signedQueries) as Promise<{ i: (query: string) => Date | null }>,
  ]);
  const {
    F: resolveSessionAuthTime,
    L: searchParamsToQuery,
    M: removeMaxAgeFromQuery,
    N: removePromptFromQuery,
    O: normalizeTimestampValue,
    T: isSessionFreshForSignedQuery,
  } = shapes;
  return (probe: OAuthRequestProbe) => {
    switch (probe.operation) {
      case "query":
        return searchParamsToQuery(new URLSearchParams(probe.pairs));
      case "removeMaxAge":
        return [...removeMaxAgeFromQuery(new URLSearchParams(probe.pairs))];
      case "removePrompt":
        return [...removePromptFromQuery(new URLSearchParams(probe.pairs), probe.prompt)];
      case "issuedAt":
        return clockResult(signatures.i(probe.query));
      case "fresh":
        return isSessionFreshForSignedQuery(
          fromClock(probe.value),
          probe.issuedAt === null ? undefined : new Date(probe.issuedAt),
        );
      case "normalize":
        return clockResult(normalizeTimestampValue(fromClock(probe.value)));
      case "authTime":
        return clockResult(resolveSessionAuthTime(fromClock(probe.value)));
      case "encodeBasic":
        return encodeBasicCredentials(probe.id, probe.secret);
      case "decodeBasic":
        try {
          return decodeBasicCredentials(probe.header);
        } catch (error) {
          return { error: (error as Error).message };
        }
    }
  };
}

let published: ReturnType<typeof publishedOAuthRequestValues> | undefined;

export async function oauthRequestValues(request: Request) {
  const probes = (await request.json()) as OAuthRequestProbe[];
  const evaluate = await (published ??= publishedOAuthRequestValues());
  return Response.json(probes.map(evaluate));
}
