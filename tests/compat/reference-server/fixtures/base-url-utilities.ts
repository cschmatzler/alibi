type Protocol = "http" | "https" | "auto";
export type DynamicBase = {
  allowedHosts: string[];
  protocol?: Protocol;
  fallback?: string;
};
export type RequestSource = { url: string; headers: [string, string][] };
export type BaseUrlProbe =
  | { operation: "trim"; value: string }
  | { operation: "matches"; host: string; pattern: string }
  | { operation: "trusted"; url: string; patterns: string[]; allowRelativePaths: boolean }
  | { operation: "host"; source: RequestSource; trustProxy: boolean }
  | { operation: "protocol"; source: RequestSource; protocol?: Protocol; trustProxy: boolean }
  | {
      operation: "dynamic";
      config: DynamicBase;
      source: RequestSource;
      path: string;
      trustProxy: boolean;
    }
  | {
      operation: "static" | "resolve";
      config?: string | DynamicBase;
      source?: RequestSource;
      path?: string;
      loadEnv?: boolean;
      trustProxy: boolean;
    };

function request(source?: RequestSource) {
  return source && new Request(source.url, { headers: source.headers });
}

export async function publishedBaseUrlUtilities() {
  const entry = import.meta.resolve("better-auth");
  const url = new URL("./utils/url.mjs", entry).href;
  const {
    getBaseURL,
    getHostFromSource,
    getProtocolFromSource,
    matchesHostPattern,
    resolveBaseURL,
    resolveDynamicBaseURL,
    trimTrailingSlashes,
  } = (await import(/* @vite-ignore */ url)) as {
    getBaseURL(
      url?: string,
      path?: string,
      source?: Request,
      loadEnv?: boolean,
      trustProxy?: boolean,
    ): string | undefined;
    getHostFromSource(source: Request, trustProxy?: boolean): string | null;
    getProtocolFromSource(source: Request, protocol?: Protocol, trustProxy?: boolean): string;
    matchesHostPattern(host: string, pattern: string): boolean;
    resolveBaseURL(
      config: string | DynamicBase | undefined,
      path: string,
      source?: Request,
      loadEnv?: boolean,
      trustProxy?: boolean,
    ): string | undefined;
    resolveDynamicBaseURL(
      config: DynamicBase,
      source: Request,
      path: string,
      trustProxy?: boolean,
    ): string;
    trimTrailingSlashes(value: string): string;
  };
  const originModule = new URL("./auth/trusted-origins.mjs", entry).href;
  const { matchesOriginPattern } = (await import(/* @vite-ignore */ originModule)) as {
    matchesOriginPattern(
      url: string,
      pattern: string,
      settings: { allowRelativePaths: boolean },
    ): boolean;
  };
  return (probe: BaseUrlProbe) => {
    try {
      switch (probe.operation) {
        case "trim":
          return trimTrailingSlashes(probe.value);
        case "matches":
          return matchesHostPattern(probe.host, probe.pattern);
        case "trusted":
          return ["http://localhost:3000", ...probe.patterns].some((pattern) =>
            matchesOriginPattern(probe.url, pattern, {
              allowRelativePaths: probe.allowRelativePaths,
            }),
          );
        case "host":
          return getHostFromSource(request(probe.source)!, probe.trustProxy);
        case "protocol":
          return getProtocolFromSource(request(probe.source)!, probe.protocol, probe.trustProxy);
        case "dynamic":
          return resolveDynamicBaseURL(
            probe.config,
            request(probe.source)!,
            probe.path,
            probe.trustProxy,
          );
        case "static":
          return (
            getBaseURL(
              probe.config as string | undefined,
              probe.path,
              request(probe.source),
              probe.loadEnv,
              probe.trustProxy,
            ) ?? null
          );
        case "resolve":
          return (
            resolveBaseURL(
              probe.config,
              probe.path ?? "/api/auth",
              request(probe.source),
              probe.loadEnv,
              probe.trustProxy,
            ) ?? null
          );
      }
    } catch (error) {
      return { error: (error as Error).message };
    }
  };
}

let published: ReturnType<typeof publishedBaseUrlUtilities> | undefined;

export async function baseUrlUtilities(request: Request) {
  const probes = (await request.json()) as BaseUrlProbe[];
  const evaluate = await (published ??= publishedBaseUrlUtilities());
  return Response.json(probes.map(evaluate));
}
