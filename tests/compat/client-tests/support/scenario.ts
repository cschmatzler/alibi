import { createHash } from "node:crypto";
import { mkdir } from "node:fs/promises";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { createAuthClient } from "better-auth/client";
import {
  adminClient,
  emailOTPClient,
  magicLinkClient,
  usernameClient,
} from "better-auth/client/plugins";
import { test } from "vitest";
import { ZodError } from "zod";

import { writeArtifact } from "../../support/files.ts";
import { hashLabel } from "../../support/files.ts";
import { CLIENT_ROOT, fileDigest } from "./assurance/common";
import {
  type ComparisonContext,
  compareValues,
  type Difference,
  type PhysicalObservation,
} from "./compare";
import { recordCoverage } from "./coverage";
import { authProfilePath, type FixtureProfile } from "./profiles";

function configuredClient(
  baseURL: string,
  fetchImpl: (input: string | URL | Request, init?: RequestInit) => Promise<Response>,
) {
  return createAuthClient({
    baseURL,
    plugins: [usernameClient(), adminClient(), emailOTPClient(), magicLinkClient()],
    fetchOptions: { customFetchImpl: fetchImpl },
  });
}

import {
  assuranceEvent,
  collectPinnedTests,
  mergeScenarioCoverage,
  PinnedTestReplayError,
  type ScenarioCoverage,
  type ScenarioOutcome,
  type PinnedTestEvidence,
  scenarioCoverage,
  setAssurancePhase,
  withClientCoverage,
} from "./assurance/evidence";
import { assertExactJsonModelPayload } from "./assurance/exact-json";
import {
  pairedTracedCookies,
  pairedTracedHeader,
  pairedTracedStatus,
  type ExactTransportPair,
} from "./assurance/exact-transport";
import { createAuthClientWitness, type SdkExportReceipt } from "./assurance/sdk-export";
import { RUST_BASE_URL, requireHealthy, TS_BASE_URL } from "./config";
import {
  expireDevice,
  expireInvitation,
  type GitHubEmailRecord,
  promoteAdmin,
  readChangeEmailConfirmation,
  readDeviceState,
  readResidue,
  readTwoFactorOtp,
  readUserState,
  readVerificationEmail,
  readVerificationState,
  removeCredentialAccount,
  resetServerState,
  seedDeleteUserToken,
  seedOAuthAccount,
  seedResetPasswordToken,
  setGitHubProfile,
  setOAuthRefreshMode,
  setResetPasswordMode,
  setSocialProfile,
} from "./controls";
import { normalizeClientValue } from "./normalize";
import { serializeObservationReceipt } from "./observation-receipt";
import { ORACLE_RECEIPTS, type OracleExpectations, oracleFindings } from "./oracle";
import { createTracingFetch, requestWindow, type TraceEntry } from "./trace";

type ScenarioServerContext = {
  baseURL: string;
  oauthBaseURL: string;
  implementation: "typescript" | "rust";
  actor(
    name?: string,
    profile?: FixtureProfile,
  ): {
    client: ReturnType<typeof configuredClient>;
    fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
  };
  uniqueEmail(prefix: string): string;
  uniqueToken(prefix: string): string;
  snapshot<T>(value: T): unknown;
  /** Record complete transport observations from separately captured concurrent requests. */
  recordTransport(entries: readonly TraceEntry[]): void;
  rawRequest(args: {
    actor?: string;
    path: string;
    method?: string;
    body?: BodyInit;
    headers?: HeadersInit;
    json?: unknown;
    expectedJson?: Parameters<typeof assertExactJsonModelPayload>[2];
    redirect?: RequestRedirect;
  }): Promise<{
    status: number;
    location: string | null;
    body: unknown;
  }>;
  expireInvitation(args: { invitationId: string; expiresAt: string }): Promise<unknown>;
  readUserState(args: { userId: string; includeProfile?: boolean }): Promise<unknown>;
  readDeviceState(args: { deviceCode: string }): Promise<unknown>;
  expireDevice(args: { deviceCode: string; expiresAt: string }): Promise<unknown>;
  readVerificationState(args: { identifier: string }): Promise<unknown>;
  resetServerState(): Promise<unknown>;
  setResetPasswordMode(mode: "capture" | "throw"): Promise<unknown>;
  seedResetPasswordToken(args: {
    email: string;
    token: string;
    expiresAt: string;
  }): Promise<unknown>;
  setOAuthRefreshMode(mode: "success" | "error"): Promise<unknown>;
  setSocialProfile(args: {
    sub?: string;
    email?: string;
    name?: string;
    image?: string | null;
    emailVerified?: boolean;
    idTokenValid?: boolean;
  }): Promise<unknown>;
  setGitHubProfile(args: {
    id?: string;
    login?: string;
    name?: string | null;
    email?: string | null;
    avatarUrl?: string | null;
    emails?: GitHubEmailRecord[];
  }): Promise<unknown>;
  seedOAuthAccount(args: {
    email: string;
    providerId?: string;
    accountId?: string;
    accessToken?: string | null;
    refreshToken?: string | null;
    idToken?: string | null;
    accessTokenExpiresAt?: string | null;
    refreshTokenExpiresAt?: string | null;
    scope?: string | null;
  }): Promise<string>;
  readUserState(args: { userId: string; includeProfile?: boolean }): Promise<unknown>;
  readVerificationEmail(args: { email: string }): Promise<unknown>;
  readTwoFactorOtp(args: { email: string }): Promise<unknown>;
  readChangeEmailConfirmation(args: { email: string }): Promise<unknown>;
  seedDeleteUserToken(args: { email: string; token: string; expiresAt: string }): Promise<unknown>;
  removeCredentialAccount(args: { email: string }): Promise<unknown>;
  promoteAdmin(args: { email: string }): Promise<unknown>;
};

export type ScenarioContext = ScenarioServerContext;

type ScenarioRun = {
  oauthURL: string;
  startedAt: number;
  finishedAt: number;
  observation: unknown;
  traces: TraceEntry[];
  physicalObservations: PhysicalObservation[];
  pinnedTests?: PinnedTestEvidence[];
  adapterCallbacks?: string;
  sdkExport?: SdkExportReceipt;
};

async function observeCreateAuthClient(traces: TraceEntry[]): Promise<SdkExportReceipt> {
  const { specifier, id, binding, requests } = createAuthClientWitness;
  const entrypoint = import.meta.resolve(specifier);
  const target = new URL("./vanilla.mjs", entrypoint);
  const [implementation, sourceSha256, bindingSha256] = await Promise.all([
    import(target.href),
    fileDigest(fileURLToPath(entrypoint)),
    fileDigest(fileURLToPath(target)),
  ]);
  if (implementation.createAuthClient !== createAuthClient) {
    throw new Error("The scenario used a different createAuthClient binding");
  }
  const actual: SdkExportReceipt["requests"] = traces.map(({ method, path, responseStatus }) => [
    method,
    path,
    responseStatus,
  ]);
  if (JSON.stringify(actual) !== JSON.stringify(requests)) {
    throw new Error("The SDK export witness did not exercise the complete session workflow");
  }
  return { id, sourceSha256, binding, bindingSha256, requests: actual };
}

async function runScenario(
  label: "TS" | "Rust",
  baseURL: string,
  seed: string,
  scenario: (ctx: ScenarioServerContext) => Promise<unknown>,
  scenarioName: string,
  onCoverage: (coverage: ScenarioCoverage) => void,
): Promise<ScenarioRun> {
  setAssurancePhase(scenarioName, label);
  const health = await requireHealthy(baseURL, label);
  await resetServerState(baseURL);
  const residue = await readResidue(baseURL);

  if (Object.keys(residue).length) {
    throw new Error(`${label} reset left rows behind: ${JSON.stringify(residue)}`);
  }

  const startedAt = Date.now();
  const traces: TraceEntry[] = [];
  const physicalObservations: PhysicalObservation[] = [];

  async function physical(
    kind: PhysicalObservation["kind"],
    owner: string,
    read: Promise<unknown>,
  ) {
    const value = await read;
    const body = structuredClone(value);
    physicalObservations.push({
      kind,
      owner,
      body,
      digest: createHash("sha256").update(JSON.stringify(body)).digest("hex"),
    });
    return value;
  }

  const actors = new Map<
    string,
    {
      client: ReturnType<typeof configuredClient>;
      fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
    }
  >();
  const shortSeed = seed.replace(/-/g, "").slice(0, 12);
  const oauthBaseURL = health.oauthBaseURL ?? baseURL.replace("localhost", "127.0.0.1");

  const context: ScenarioServerContext = {
    baseURL,
    oauthBaseURL,
    implementation: health.backend === undefined ? "typescript" : "rust",
    actor(name = "primary", profile) {
      const actorKey = `${profile ?? "default"}:${name}`;
      const existing = actors.get(actorKey);

      if (existing) {
        return existing;
      }

      const authPath = profile ? authProfilePath(profile) : "/api/auth";
      const fetchImpl = createTracingFetch(baseURL, name, traces, authPath);
      const actor = {
        client: configuredClient(`${baseURL}${authPath}`, fetchImpl),
        fetch(input: string | URL | Request, init?: RequestInit) {
          return fetchImpl(input, init);
        },
      };
      actors.set(actorKey, actor);
      return actor;
    },
    uniqueEmail(prefix) {
      return `${prefix}-${shortSeed}@test.com`;
    },
    uniqueToken(prefix) {
      return `${prefix}-${shortSeed}`;
    },
    snapshot(value) {
      return normalizeClientValue(value);
    },
    async rawRequest({
      actor = "primary",
      path,
      method = "GET",
      body,
      headers,
      json,
      expectedJson,
      redirect,
    }) {
      const requestHeaders = new Headers(headers);
      let requestBody = body;

      if (json !== undefined) {
        requestHeaders.set("content-type", "application/json");
        requestBody = JSON.stringify(json);
      }

      const model = expectedJson === undefined ? undefined : structuredClone(expectedJson);
      const response = await context.actor(actor).fetch(path, {
        method,
        headers: requestHeaders,
        body: requestBody,
        redirect,
      });
      let parsed: unknown = null;
      if (model !== undefined) {
        parsed = await response.json();
        assertExactJsonModelPayload(response, parsed, model);
      } else {
        const text = await response.text();
        if (text) {
          try {
            parsed = JSON.parse(text);
          } catch {
            parsed = text;
          }
        }
      }

      return {
        status: response.status,
        location: response.headers.get("location"),
        body: parsed,
      };
    },
    recordTransport(entries) {
      traces.push(...entries);
    },
    readDeviceState(args) {
      return readDeviceState(baseURL, args);
    },
    expireDevice(args) {
      return expireDevice(baseURL, args);
    },
    readVerificationState(args) {
      return physical("verification", args.identifier, readVerificationState(baseURL, args));
    },
    resetServerState() {
      return resetServerState(baseURL);
    },
    setResetPasswordMode(mode) {
      return setResetPasswordMode(baseURL, mode);
    },
    seedResetPasswordToken(args) {
      return seedResetPasswordToken(baseURL, args);
    },
    setOAuthRefreshMode(mode) {
      return setOAuthRefreshMode(baseURL, mode);
    },
    setSocialProfile(args) {
      return setSocialProfile(baseURL, args);
    },
    setGitHubProfile(args) {
      return setGitHubProfile(baseURL, args);
    },
    seedOAuthAccount(args) {
      return seedOAuthAccount(baseURL, args);
    },
    readUserState(args) {
      return physical("session", args.userId, readUserState(baseURL, args));
    },
    expireInvitation(args) {
      return expireInvitation(baseURL, args);
    },
    readVerificationEmail(args) {
      return readVerificationEmail(baseURL, args);
    },
    readTwoFactorOtp(args) {
      return readTwoFactorOtp(baseURL, args);
    },
    readChangeEmailConfirmation(args) {
      return readChangeEmailConfirmation(baseURL, args);
    },
    seedDeleteUserToken(args) {
      return seedDeleteUserToken(baseURL, args);
    },
    removeCredentialAccount(args) {
      return removeCredentialAccount(baseURL, args);
    },
    promoteAdmin(args) {
      return promoteAdmin(baseURL, args);
    },
  };

  await scenarioCoverage("begin", label, scenarioName);

  const candidateSdkWorkflow =
    label === "Rust" &&
    scenarioName === createAuthClientWitness.scenario &&
    process.env.COMPAT_ASSURANCE_CLIENT_WORKER === "1" &&
    !process.env.COMPAT_ASSURANCE_RIGHT_BRIDGE;
  let clientCoverage: ScenarioCoverage | undefined;
  try {
    const execution = await withClientCoverage(
      label,
      scenarioName,
      () => collectPinnedTests(() => scenario(context)),
      (coverage) => {
        clientCoverage = coverage;
      },
      candidateSdkWorkflow,
    );
    return {
      oauthURL: oauthBaseURL,
      startedAt,
      observation: normalizeClientValue(execution.result),
      finishedAt: Date.now(),
      traces,
      physicalObservations,
      pinnedTests: execution.proofs,
      adapterCallbacks: execution.adapterCallbacks,
      ...(candidateSdkWorkflow && { sdkExport: await observeCreateAuthClient(traces) }),
    };
  } finally {
    const coverage = await scenarioCoverage("end", label, scenarioName);
    if (coverage) {
      onCoverage(clientCoverage ? mergeScenarioCoverage(coverage, clientCoverage) : coverage);
    } else if (candidateSdkWorkflow && clientCoverage) {
      onCoverage(clientCoverage);
    }
  }
}

function formatDiffs(title: string, differences: Difference[]) {
  return [title, ...differences.map((entry) => `- ${entry.path}: ${entry.reason}`)].join("\n");
}

/** Split comparator output into client-visible and raw-transport drift. Every difference must land in exactly one bucket. */
export function classifyDifferences(differences: readonly Difference[]) {
  const clientDiffs = differences.filter(
    (entry) => entry.path === "observation" || entry.path.startsWith("observation."),
  );
  const rawDiffs = differences.filter(
    (entry) => entry.path === "traces" || entry.path.startsWith("traces."),
  );
  const unclassified = differences.filter(
    (entry) => !clientDiffs.includes(entry) && !rawDiffs.includes(entry),
  );
  return { clientDiffs, rawDiffs, unclassified };
}

const requestedAssuranceScenarios = process.env.COMPAT_ASSURANCE_SCENARIOS;
const selectedAssuranceScenarios = requestedAssuranceScenarios
  ? new Set<string>(JSON.parse(requestedAssuranceScenarios))
  : undefined;

export function compatScenario(
  scenarioName: string,
  scenario: (ctx: ScenarioServerContext) => Promise<unknown>,
  stateTransitions: readonly string[] = [],
  timeoutMs = 30_000,
  options: {
    readonly oauthProxyProfileSecret?: string;
    readonly oauthProxyProfileManagedKeys?: ComparisonContext["oauthProxyProfileManagedKeys"];
    readonly sessionCookieSecretsByAuthPath?: Readonly<Record<string, string>>;
    readonly managedAccountCookieProfiles?: ComparisonContext["managedAccountCookieProfiles"];
    readonly remoteJwtSignerSecret?: ComparisonContext["remoteJwtSignerSecret"];
    readonly organizationInvitationLifetimeMs?: number;
    readonly organizationInvitationAuthPath?: string;
    readonly reactOrganizationSessionClock?: true;
    readonly anonymousCancellationClock?: true;
    readonly scimUserPatchClock?: true;
    readonly verificationDefaultClock?: true;
    readonly pinnedOrganizationLifecycleClock?: true;
    readonly sessionCookieSecret?: string;
    /** External service required by this scenario; register an explicit skip when absent. */
    readonly requiresEnvironment?: string;
    /** Deliberate unrouted or failing reference requests; see `support/oracle.ts`. */
    readonly oracle?: OracleExpectations;
  } = {},
  reproduction?: unknown,
) {
  if (selectedAssuranceScenarios && !selectedAssuranceScenarios.has(scenarioName)) {
    test.skip(scenarioName, () => undefined);
    return;
  }
  const { oracle, requiresEnvironment, ...comparisonOptions } = options;
  assuranceEvent({ event: "registered", name: scenarioName });
  const register = requiresEnvironment && !process.env[requiresEnvironment] ? test.skip : test;
  register(
    scenarioName,
    async ({ task }) => {
      const seed = `${Date.now()}-${crypto.randomUUID()}`;
      const outcome: ScenarioOutcome = {
        name: scenarioName,
        file: relative(CLIENT_ROOT, task.file.filepath),
        status: "failed",
        coverage: {},
      };
      let phase: "TS" | "Rust" = "TS";
      let failure: ScenarioOutcome["failure"] = "scenario";
      assuranceEvent({ event: "started", name: scenarioName });

      try {
        const ts = await runScenario(
          "TS",
          TS_BASE_URL,
          seed,
          scenario,
          scenarioName,
          (coverage) => {
            outcome.coverage.TS = coverage;
          },
        );
        phase = "Rust";
        const rust = await runScenario(
          "Rust",
          RUST_BASE_URL,
          seed,
          scenario,
          scenarioName,
          (coverage) => {
            outcome.coverage.Rust = coverage;
          },
        );
        if (JSON.stringify(ts.pinnedTests) !== JSON.stringify(rust.pinnedTests)) {
          throw new Error("Paired sides ran different pinned upstream tests");
        }
        outcome.pinnedTests = ts.pinnedTests;
        if (ts.adapterCallbacks !== rust.adapterCallbacks) {
          throw new Error("Paired sides ran different adapter callback rows");
        }
        if (ts.adapterCallbacks !== undefined && rust.adapterCallbacks !== undefined) {
          outcome.adapterCallbacks = { TS: ts.adapterCallbacks, Rust: rust.adapterCallbacks };
        }
        const observationsDirectory = process.env.COMPAT_OBSERVATIONS_DIR;
        if (observationsDirectory) {
          await mkdir(observationsDirectory, { recursive: true });
          await writeArtifact(
            join(observationsDirectory, `${hashLabel(scenarioName)}.json`),
            serializeObservationReceipt({ scenarioName, ts, rust }),
          );
        }
        const comparison = {
          sessionCookieSecret: "compat-test-only-key-not-real-minimum-32chars",
          compactSessionCacheSecret: "compat-test-only-key-not-real-minimum-32chars",
          ...comparisonOptions,
          leftBaseURL: TS_BASE_URL,
          rightBaseURL: RUST_BASE_URL,
          leftStartedAt: ts.startedAt,
          rightStartedAt: rust.startedAt,
          leftFinishedAt: ts.finishedAt,
          rightFinishedAt: rust.finishedAt,
          leftPhysicalObservations: ts.physicalObservations,
          rightPhysicalObservations: rust.physicalObservations,
          leftRequestWindows: ts.traces.map((trace) => trace[requestWindow]),
          rightRequestWindows: rust.traces.map((trace) => trace[requestWindow]),
          leftOAuthURL: ts.oauthURL,
          rightOAuthURL: rust.oauthURL,
        };
        // Retain one identity graph across values and transport, and give the
        // trace shape markers their explicit scope when comparing type labels.
        const transportPairs: ExactTransportPair[] = [];
        const differences = compareValues(
          { observation: ts.observation, traces: ts.traces },
          { observation: rust.observation, traces: rust.traces },
          comparison,
          process.env.COMPAT_ASSURANCE_EXACT_STATUS === "1"
            ? (index, reference, candidate) => {
                const left = ts.traces[index];
                const right = rust.traces[index];
                if (!left || !right) return;
                const receipt = pairedTracedStatus(scenarioName, left, right, reference, candidate);
                if (receipt) transportPairs.push(receipt);
              }
            : undefined,
          process.env.COMPAT_ASSURANCE_EXACT_HEADERS === "1"
            ? (index, header, reference, candidate, presenceOnly) => {
                const left = ts.traces[index];
                const right = rust.traces[index];
                if (!left || !right) return;
                const receipt = pairedTracedHeader(
                  scenarioName,
                  left,
                  right,
                  header,
                  reference,
                  candidate,
                  presenceOnly,
                );
                if (receipt) transportPairs.push(receipt);
              }
            : undefined,
          process.env.COMPAT_ASSURANCE_EXACT_COOKIES === "1"
            ? (index, reference, candidate, comparedHttpOnly) => {
                const left = ts.traces[index];
                const right = rust.traces[index];
                if (!left || !right) return;
                transportPairs.push(
                  ...pairedTracedCookies(
                    scenarioName,
                    left,
                    right,
                    reference,
                    candidate,
                    comparedHttpOnly,
                  ),
                );
              }
            : undefined,
        );
        const { clientDiffs, rawDiffs, unclassified } = classifyDifferences(differences);
        outcome.paths = differences.map((difference) => difference.path);
        failure = "comparison";

        if (unclassified.length) {
          throw new Error(
            formatDiffs(
              `Comparator reported drift outside the observation and trace roots: ${scenarioName}`,
              unclassified,
            ),
          );
        }

        if (clientDiffs.length) {
          throw new Error(formatDiffs(`Client-visible drift: ${scenarioName}`, clientDiffs));
        }

        if (rawDiffs.length) {
          throw new Error(formatDiffs(`Raw trace drift: ${scenarioName}`, rawDiffs));
        }

        // Agreement only counts when the reference actually served the scenario.
        failure = "scenario";
        const oracleProblems = oracleFindings(ts.traces, oracle);

        if (oracle) {
          await writeArtifact(
            new URL(`${hashLabel(scenarioName)}.json`, ORACLE_RECEIPTS),
            JSON.stringify({
              scenario: scenarioName,
              needed: oracleFindings(ts.traces).length > 0,
            }),
          );
        }

        if (oracleProblems.length) {
          throw new Error(
            [
              `The reference server did not exercise ${scenarioName}:`,
              ...oracleProblems.map((problem) => `- ${problem}`),
            ].join("\n"),
          );
        }

        failure = "infrastructure";
        await recordCoverage(scenarioName, ts.traces, stateTransitions, TS_BASE_URL);
        if (rust.sdkExport) outcome.sdkExport = rust.sdkExport;
        for (const receipt of transportPairs) assuranceEvent(receipt);
        outcome.status = "passed";
      } catch (error) {
        const cause = error instanceof PinnedTestReplayError ? error.cause : error;
        outcome.failure =
          failure === "comparison" || failure === "infrastructure"
            ? failure
            : cause instanceof Error && cause.name === "InvalidSequence"
              ? "invalid-sequence"
              : cause instanceof Error && cause.name === "ModelViolation"
                ? "model"
                : cause instanceof Error &&
                    (cause.name === "AssertionError" ||
                      cause.message.startsWith("expect(") ||
                      cause.name === "ZodError")
                  ? "assertion"
                  : "scenario";
        outcome.phase = phase;
        outcome.signature = `${phase}:${outcome.failure}:${
          outcome.failure === "comparison"
            ? outcome.paths
                ?.map((path) => path.replace(/\.\d+(?=\.|$)/g, ".[]"))
                .sort()
                .join(",")
            : error instanceof Error
              ? error.message.split("\n")[0]
              : String(error)
        }`;

        if (outcome.failure === "assertion" && cause instanceof Error) {
          outcome.signature += `:${cause.stack?.split("\n").find((line) => line.includes("/tests/") && !line.includes("/support/")) ?? "unknown-assertion-site"}`;
        }

        if (cause instanceof ZodError) {
          outcome.signature = `${phase}:assertion:validation:${JSON.stringify(cause.issues.map((issue) => ({ code: issue.code, path: issue.path })))}`;
        }

        outcome.reproduction = reproduction;
        throw error;
      } finally {
        assuranceEvent({ event: "finished", ...outcome });
      }
    },
    timeoutMs,
  );
}
