import {
  createHash,
  createHmac,
  timingSafeEqual,
  hkdfSync,
  createDecipheriv,
  createPublicKey,
  verify,
} from "node:crypto";

import { sessionSchema, userSchema } from "@better-auth/core/db";
import { safeJSONParse } from "@better-auth/core/utils/json";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { Cookie } from "tough-cookie";
import { z } from "zod";

import {
  authenticatedManagedAccountCookie,
  managedAccountCookieReceipt,
  type ManagedAccountCookieProfile,
} from "./managed-account-cookie";
import { normalizeClientValue } from "./normalize";
import { remoteJwtDefaultCopy, remoteJwtDefaultPublication } from "./remote-jwt-publication";
import { samlLogoutProjection } from "./saml-redirect";
import type { RequestWindow } from "./trace";
import {
  samePublication,
  verificationPublicationPairs,
  type PublicationPair,
} from "./verification-publication";

/** A safe diagnostic without response secrets. */
export type Difference = { readonly path: string; readonly reason: string };

/** Original complete responses from the existing read-only physical controls. */
export type PhysicalObservation = {
  readonly kind: "session" | "verification";
  readonly owner: string;
  readonly body: unknown;
  readonly digest: string;
};

/** Explicit fixture origins and scenario clocks used to compare runtime output. */
export type ComparisonContext = {
  readonly leftPhysicalObservations?: readonly PhysicalObservation[];
  readonly rightPhysicalObservations?: readonly PhysicalObservation[];
  readonly sessionCookieSecret?: string;
  /** One expected signing key per issuing auth runtime; retained keys are never candidates. */
  readonly sessionCookieSecretsByAuthPath?: Readonly<Record<string, string>>;
  readonly compactSessionCacheSecret?: string;
  readonly managedAccountCookieProfiles?: Readonly<Record<string, ManagedAccountCookieProfile>>;
  readonly oauthProxyProfileSecret?: string;
  /** Managed proxy fixtures select one declared envelope version, never try a key ring. */
  readonly oauthProxyProfileManagedKeys?: {
    readonly keys: Readonly<Record<number, string>>;
  };
  /** Configured lifetime for the invitation lifecycle fixture's issued responses. */
  readonly organizationInvitationLifetimeMs?: number;
  readonly organizationInvitationAuthPath?: string;
  /** Match React's session refetch timestamps to its observed active-organization writes. */
  readonly reactOrganizationSessionClock?: true;
  /** Match the anonymous cancellation fixture's retained rows to their actual writes. */
  readonly anonymousCancellationClock?: true;
  readonly scimUserPatchClock?: true;
  readonly verificationDefaultClock?: true;
  readonly pinnedOrganizationLifecycleClock?: true;
  readonly leftBaseURL: string;
  readonly rightBaseURL: string;
  readonly leftOAuthURL?: string | undefined;
  readonly rightOAuthURL?: string | undefined;
  readonly leftStartedAt: number;
  readonly rightStartedAt: number;
  readonly leftFinishedAt?: number;
  readonly rightFinishedAt?: number;
  readonly leftRequestWindows?: readonly (RequestWindow | undefined)[];
  readonly rightRequestWindows?: readonly (RequestWindow | undefined)[];
  /** Actual raw-profile application signer key; admits only its observed null-default publication. */
  readonly remoteJwtSignerSecret?: string;
};

const entityKeys = new Set([
  "client_id",
  "clientId",
  "user_id",
  "id",
  "accountId",
  "userId",
  "sessionId",
  // Signed post-login clearance is the same session identity, not an opaque
  // token. Keep it in the existing bijection so changed bindings still fail.
  "ba_pl",
  "organizationId",
  "memberId",
  "invitationId",
  "roleId",
  "inviterId",
  "activeOrganizationId",
  "activeTeamId",
  "teamId",
  "impersonatedBy",
  "referenceId",
]);

const opaqueKeys = new Set([
  "client_secret",
  "nonce",
  "token",
  "sessionToken",
  "state",
  "challenge",
  "code_challenge",
  "device_code",
  "user_code",
  "access_token",
  "refresh_token",
]);

const opaqueAliases: Readonly<Record<string, string>> = {
  idTokenNonce: "nonce",
  deviceCode: "device_code",
  userCode: "user_code",
  "set-ott": "token",
};

const urlKeys = new Set([
  "url",
  "location",
  "path",
  "verification_uri",
  "verification_uri_complete",
  "authorization_endpoint",
  "token_endpoint",
  "jwks_uri",
  "registration_endpoint",
  "introspection_endpoint",
  "revocation_endpoint",
  "userinfo_endpoint",
  "end_session_endpoint",
]);

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function traceShape(path: string): boolean {
  return /^\.?traces\.\d+\.(?:request|response)BodyShape(?:\.|$)/.test(path);
}

/** A bijection preserves identity, repeated references, and token rotation across a run. */
export function compareValues(
  left: unknown,
  right: unknown,
  context: ComparisonContext,
  exactTraceStatus?: (index: number, reference: number, candidate: number) => void,
  exactTraceHeader?: (
    index: number,
    header: string,
    reference: string,
    candidate: string,
    presenceOnly?: true,
  ) => void,
  exactTraceCookies?: (
    index: number,
    reference: Record<string, unknown>,
    candidate: Record<string, unknown>,
    comparedHttpOnly: (scope: string) => boolean,
  ) => void,
): Difference[] {
  const differences: Difference[] = [];
  const literalCookieHttpOnly = exactTraceCookies && new Set<string>();
  const identities = new Map<string, string>();
  const reverseIdentities = new Map<string, string>();
  const fail = (path: string, reason: string) => {
    differences.push({ path, reason });
  };
  const normalizedLeft = normalizeClientValue(left);
  const normalizedRight = normalizeClientValue(right);
  const scimMetadataDates = new Set<string>();
  const collectScimDates = (value: unknown, path = "") => {
    if (Array.isArray(value)) {
      value.forEach((child, index) => collectScimDates(child, `${path ? `${path}.` : ""}${index}`));
      return;
    }
    if (!record(value)) return;
    if (
      Array.isArray(value.schemas) &&
      value.schemas.some(
        (schema) =>
          schema === "urn:ietf:params:scim:schemas:core:2.0:Group" ||
          schema === "urn:ietf:params:scim:schemas:core:2.0:User",
      )
    ) {
      for (const field of ["created", "lastModified"]) {
        scimMetadataDates.add(`${path ? `${path}.` : ""}meta.${field}`);
      }
    }
    for (const [key, child] of Object.entries(value)) {
      collectScimDates(child, `${path ? `${path}.` : ""}${key}`);
    }
  };
  collectScimDates(normalizedLeft);
  collectScimDates(normalizedRight);

  const authorizationSessions = (root: unknown) => {
    const sessions = new Map<string, { userId: string; createdAt: number }>();
    const observed =
      record(root) && record(root.observation) ? root.observation.authorizationSession : undefined;
    if (record(observed) && record(observed.session)) {
      const session = observed.session;
      if (
        typeof session.id === "string" &&
        typeof session.userId === "string" &&
        typeof session.createdAt === "string"
      ) {
        const createdAt = Date.parse(session.createdAt);
        if (Number.isFinite(createdAt)) {
          sessions.set(session.id, { userId: session.userId, createdAt });
        }
      }
    }
    return sessions;
  };
  // Only the declared OIDC issuance observation gets generated-claim normalization.
  // Each value must first prove its binding to the actual client, access token and session.
  const oidcClaims = (
    root: unknown,
    claims: Record<string, unknown>,
    header: Record<string, unknown>,
    path: string,
  ) => {
    if (path !== "observation.issued.id_token" || !record(root) || !record(root.observation)) {
      return claims;
    }
    const observation = root.observation;
    if (
      !record(observation.issued) ||
      typeof observation.issued.access_token !== "string" ||
      typeof observation.clientId !== "string" ||
      !record(observation.authorizationSession) ||
      !record(observation.authorizationSession.session)
    ) {
      return claims;
    }
    const session = observation.authorizationSession.session;
    if (claims.aud !== observation.clientId) {
      fail(`${path}.payload.aud`, "OIDC audience is not its observed client");
      return claims;
    }
    const algorithm = typeof header.alg === "string" ? header.alg : "";
    const digest = createHash(
      algorithm === "EdDSA" || algorithm.endsWith("512")
        ? "sha512"
        : algorithm.endsWith("384")
          ? "sha384"
          : "sha256",
    )
      .update(observation.issued.access_token)
      .digest();
    const expected = digest.subarray(0, digest.length / 2).toString("base64url");
    if (claims.at_hash !== expected) {
      fail(`${path}.payload.at_hash`, "OIDC access hash is not bound to its observed access token");
      return claims;
    }
    const createdAt = typeof session.createdAt === "string" ? Date.parse(session.createdAt) : NaN;
    if (!Number.isFinite(createdAt) || claims.auth_time !== Math.floor(createdAt / 1000)) {
      fail(
        `${path}.payload.auth_time`,
        "OIDC authentication time is not its observed session creation time",
      );
      return claims;
    }
    return {
      ...claims,
      aud: "<verified-client-audience>",
      at_hash: "<verified-access-hash>",
      auth_time: "<verified-session-auth-time>",
    };
  };
  const leftAuthorizationSessions = authorizationSessions(normalizedLeft);
  const rightAuthorizationSessions = authorizationSessions(normalizedRight);

  const leftRemoteJwt = context.remoteJwtSignerSecret
    ? remoteJwtDefaultPublication(
        normalizedLeft,
        context.leftRequestWindows,
        context.remoteJwtSignerSecret,
      )
    : undefined;
  const rightRemoteJwt = context.remoteJwtSignerSecret
    ? remoteJwtDefaultPublication(
        normalizedRight,
        context.rightRequestWindows,
        context.remoteJwtSignerSecret,
      )
    : undefined;
  if (context.remoteJwtSignerSecret && (!leftRemoteJwt || !rightRemoteJwt)) {
    fail(
      "observation",
      "remote JWT default expiry lacks its original signed publication, request or exact callback proof",
    );
  }
  // Decoded payload copies cannot authorize their own generated identities.
  // Keep independently observed user/session fields available for default JWTs.
  const payloads: Record<string, unknown>[] = [];

  function collectPayloads(value: unknown) {
    if (typeof value === "string") {
      const token = jwt(value);
      if (token) {
        payloads.push(token.payload);
      }
    } else if (Array.isArray(value)) {
      value.forEach(collectPayloads);
    } else if (record(value)) {
      Object.values(value).forEach(collectPayloads);
    }
  }

  collectPayloads(normalizedLeft);
  collectPayloads(normalizedRight);
  const claimObject = (value: Record<string, unknown>) =>
    (typeof value.exp === "number" && ("iss" in value || "aud" in value || "sub" in value)) ||
    payloads.some((payload) => samePublication(payload, value));
  const applicationField = (key: string) =>
    ["metadata", "custom", "additionalFields", "applicationData"].includes(key);
  const claimNamespace = (key: string) =>
    entityKeys.has(key) ? "entity" : key === "sessionToken" ? "token" : (opaqueAliases[key] ?? key);
  const claimEvidence = new Set<string>();
  const claimPair = (key: string, a: string, b: string) =>
    JSON.stringify([claimNamespace(key), a, b]);

  function collectClaimEvidence(a: unknown, b: unknown) {
    if (Array.isArray(a) && Array.isArray(b)) {
      a.forEach((child, index) => collectClaimEvidence(child, b[index]));
    } else if (record(a) && record(b) && !claimObject(a) && !claimObject(b)) {
      for (const [key, value] of Object.entries(a)) {
        if (
          applicationField(key) ||
          ["requestBodyShape", "responseBodyShape", "accountCookie"].includes(key)
        ) {
          continue;
        }
        const other = b[key];
        if (typeof value === "string" && typeof other === "string") {
          claimEvidence.add(claimPair(key, value, other));
        } else {
          collectClaimEvidence(value, other);
        }
      }
    }
  }

  collectClaimEvidence(normalizedLeft, normalizedRight);
  const pairedDates = new Set<string>();
  const invalidLifetimes = new Set<string>();
  const invalidPhysicalDates = new Set<string>();
  const dateKey = (owner: string, field: string, a: string, b: string) =>
    JSON.stringify([owner, field, Date.parse(a), Date.parse(b)]);
  const physicalOwners = new WeakMap<object, WeakMap<object, string>>();
  let nextPhysicalOwner = 0;

  function physicalOwner(a: Record<string, unknown>, b: Record<string, unknown>): string {
    let rights = physicalOwners.get(a);

    if (!rights) {
      rights = new WeakMap();
      physicalOwners.set(a, rights);
    }

    let owner = rights.get(b);

    if (!owner) {
      owner = `physical:${nextPhysicalOwner++}`;
      rights.set(b, owner);
    }

    return owner;
  }

  const dateOwners = (a: Record<string, unknown>, b: Record<string, unknown>) => [
    ...["id", "token"].flatMap((key) =>
      typeof a[key] === "string" && typeof b[key] === "string"
        ? [JSON.stringify([key, a[key], b[key]])]
        : [],
    ),
    physicalOwner(a, b),
  ];
  const approvedDate = (owners: readonly string[], field: string, a: string, b: string) =>
    owners.some((owner) => pairedDates.has(dateKey(owner, field, a, b)));
  const approveDate = (owners: readonly string[], field: string, a: string, b: string) => {
    for (const owner of owners) {
      pairedDates.add(dateKey(owner, field, a, b));
    }
  };
  const isDate = (value: unknown): value is string =>
    typeof value === "string" &&
    /^(?:\d{4}|[+-]\d{6})-\d\d-\d\dT/.test(value) &&
    Number.isFinite(Date.parse(value));
  type ClockReceipt = {
    left: RequestWindow;
    right: RequestWindow;
    leftUser: string;
    rightUser: string;
    authPath: string;
  };
  const issuances = new Map<string, ClockReceipt>();
  const cookieOwners = new Map<string, ClockReceipt>();
  const signedCookieIssuances = new Set<string>();
  const issuedMultiNames = new Map<
    string,
    { right: string; leftToken: string; rightToken: string; leftScope: string; rightScope: string }
  >();
  const emailOwners = new Map<string, { leftUser: string; rightUser: string }>();
  const verificationIssuances = new Map<
    string,
    ClockReceipt & { lifetime: number; trust?: boolean }
  >();
  const sessionCookieName =
    /^(?:__Secure-)?(?:better-auth\.session_token|device-proof\.session_token|configured-device-token)$/;

  const issuedSignatureKeys = new Map<string, string>();

  function signedCookie(
    value: string,
    expectedSecret?: string,
  ): { token: string; signerSecret: string; error?: never } | { error: string; token?: never } {
    try {
      const decoded = decodeURIComponent(value);
      const separator = decoded.lastIndexOf(".");

      if (separator < 1 || encodeURIComponent(decoded) !== value) {
        return { error: "signed session cookie encoding is not canonical" };
      }

      const token = decoded.slice(0, separator);
      const encodedSignature = decoded.slice(separator + 1);
      const signature = Buffer.from(encodedSignature, "base64");
      const signerSecret =
        expectedSecret ?? issuedSignatureKeys.get(value) ?? context.sessionCookieSecret!;
      const expected = createHmac("sha256", signerSecret).update(token).digest();

      if (
        signature.toString("base64") !== encodedSignature ||
        signature.length !== expected.length ||
        !timingSafeEqual(signature, expected)
      ) {
        return { error: "signed session cookie signature is invalid" };
      }

      return { token, signerSecret };
    } catch {
      return { error: "signed session cookie encoding is not canonical" };
    }
  }

  function issuedCookie(value: string | undefined, token: string, authPath?: string): boolean {
    if (!value) {
      return false;
    }

    const separator = value.indexOf("=");

    if (separator < 1 || !sessionCookieName.test(value.slice(0, separator))) {
      return false;
    }

    const encoded = value.slice(separator + 1);
    const secret = authPath
      ? (context.sessionCookieSecretsByAuthPath?.[authPath] ?? context.sessionCookieSecret)
      : undefined;
    const checked = signedCookie(encoded, secret);
    if (checked.token !== token) return false;
    if (secret) issuedSignatureKeys.set(encoded, secret);
    return true;
  }

  const updates = new Map<string, ClockReceipt[]>();
  const inWindows = (a: number, b: number, left: RequestWindow, right: RequestWindow) =>
    a >= left.startedAt - 5 &&
    a <= left.finishedAt &&
    b >= right.startedAt - 5 &&
    b <= right.finishedAt;

  function collectResponseDates(a: unknown, b: unknown, left: RequestWindow, right: RequestWindow) {
    if (Array.isArray(a) && Array.isArray(b)) {
      a.forEach((value, index) => collectResponseDates(value, b[index], left, right));
      return;
    }

    if (!record(a) || !record(b) || claimObject(a) || claimObject(b)) {
      return;
    }

    const owners = dateOwners(a, b);
    const issuance =
      typeof a.token === "string" && typeof b.token === "string"
        ? issuances.get(JSON.stringify([a.token, b.token]))
        : undefined;
    const issuedSession =
      issuance && issuance.leftUser === a.userId && issuance.rightUser === b.userId
        ? issuance
        : undefined;

    for (const key of Object.keys(a)) {
      if (["metadata", "custom", "additionalFields", "applicationData"].includes(key)) {
        continue;
      }

      const av = a[key];
      const bv = b[key];

      if (["createdAt", "updatedAt"].includes(key) && isDate(av) && isDate(bv)) {
        const at = Date.parse(av);
        const bt = Date.parse(bv);
        const updateReceipts =
          key === "updatedAt" && typeof a.id === "string" && typeof b.id === "string"
            ? (updates.get(JSON.stringify([a.id, b.id])) ?? [])
            : [];

        if (
          inWindows(at, bt, left, right) ||
          (issuedSession && inWindows(at, bt, issuedSession.left, issuedSession.right)) ||
          updateReceipts.some((receipt) => inWindows(at, bt, receipt.left, receipt.right))
        ) {
          approveDate(owners, key, av, bv);
        }
      } else {
        collectResponseDates(av, bv, left, right);
      }
    }

    // A session's expiry remains tied to its observed creation/update clock.
    if (
      typeof a.token === "string" &&
      typeof b.token === "string" &&
      typeof a.userId === "string" &&
      typeof b.userId === "string" &&
      isDate(a.expiresAt) &&
      isDate(b.expiresAt)
    ) {
      for (const anchor of ["createdAt", "updatedAt"]) {
        const av = a[anchor];
        const bv = b[anchor];
        if (isDate(av) && isDate(bv) && approvedDate(owners, anchor, av, bv)) {
          if (
            Math.abs(
              Date.parse(a.expiresAt) - Date.parse(av) - (Date.parse(b.expiresAt) - Date.parse(bv)),
            ) <= 1500
          ) {
            approveDate(owners, "expiresAt", a.expiresAt, b.expiresAt);
          } else {
            for (const owner of owners) {
              invalidLifetimes.add(dateKey(owner, "expiresAt", a.expiresAt, b.expiresAt));
            }
          }
        }
      }
    }
  }

  function collectFixtureTokenDate(
    a: Record<string, unknown>,
    b: Record<string, unknown>,
    left: RequestWindow,
    right: RequestWindow,
    provider: "gitlab" | "discord" = "gitlab",
  ) {
    // The declared local token endpoint returns this exact token with expires_in
    // 3600. Its deadline precedes account creation and belongs to the callback.
    if (
      a.providerId !== provider ||
      b.providerId !== provider ||
      a.accessToken !== `fixture-${provider}-access` ||
      b.accessToken !== `fixture-${provider}-access` ||
      !isDate(a.accessTokenExpiresAt) ||
      !isDate(b.accessTokenExpiresAt)
    ) {
      return;
    }
    const owners = dateOwners(a, b);
    if (
      inWindows(
        Date.parse(a.accessTokenExpiresAt) - 3600000,
        Date.parse(b.accessTokenExpiresAt) - 3600000,
        left,
        right,
      )
    ) {
      approveDate(owners, "accessTokenExpiresAt", a.accessTokenExpiresAt, b.accessTokenExpiresAt);
    } else {
      for (const owner of owners) {
        invalidLifetimes.add(
          dateKey(owner, "accessTokenExpiresAt", a.accessTokenExpiresAt, b.accessTokenExpiresAt),
        );
      }
    }
  }

  if (
    record(normalizedLeft) &&
    record(normalizedRight) &&
    Array.isArray(normalizedLeft.traces) &&
    Array.isArray(normalizedRight.traces)
  ) {
    const rightTraces = normalizedRight.traces;
    normalizedLeft.traces.forEach((trace, index) => {
      const other = rightTraces[index];
      const left = context.leftRequestWindows?.[index];
      const right = context.rightRequestWindows?.[index];

      if (!record(trace) || !record(other) || !left || !right || trace.method !== other.method) {
        return;
      }

      if (
        trace.path === other.path &&
        typeof trace.path === "string" &&
        trace.method === "POST" &&
        trace.responseStatus === 200 &&
        other.responseStatus === 200
      ) {
        const sdkIssuance =
          trace.path === "/__test/server-api/bearer" &&
          record(left.verificationInput) &&
          record(right.verificationInput) &&
          left.verificationInput.action === "sign-up" &&
          right.verificationInput.action === "sign-up" &&
          left.verificationInput.profile === "bearer-composition" &&
          right.verificationInput.profile === "bearer-composition";
        const issuancePath =
          /^(\/(?:api\/auth|__test\/profiles\/[^/]+\/api\/auth))\/(?:sign-(?:in\/(?:email|username)|up\/email)|change-password)$/.exec(
            trace.path,
          ) ?? (sdkIssuance ? [trace.path, "/__test/profiles/bearer-composition/api/auth"] : null);
        const a = trace.responseBody;
        const b = other.responseBody;

        if (
          issuancePath &&
          record(a) &&
          record(b) &&
          typeof a.token === "string" &&
          typeof b.token === "string" &&
          record(a.user) &&
          record(b.user) &&
          typeof a.user.id === "string" &&
          typeof b.user.id === "string"
        ) {
          const receipt = {
            left,
            right,
            leftUser: a.user.id,
            rightUser: b.user.id,
            authPath: issuancePath[1]!,
          };
          issuances.set(JSON.stringify([a.token, b.token]), receipt);

          if (
            context.sessionCookieSecret &&
            issuedCookie(left.issuedSessionCookie, a.token, receipt.authPath) &&
            issuedCookie(right.issuedSessionCookie, b.token, receipt.authPath)
          ) {
            signedCookieIssuances.add(JSON.stringify([a.token, b.token]));
            if (typeof a.user.email === "string" && typeof b.user.email === "string") {
              emailOwners.set(JSON.stringify([receipt.authPath, a.user.email, b.user.email]), {
                leftUser: a.user.id,
                rightUser: b.user.id,
              });
            }
            identity(a.token, b.token, `traces.${index}.responseBody.token`, "token");
          }

          const containsToken = (cookie: string | undefined, token: string) => {
            try {
              return (
                !!cookie &&
                decodeURIComponent(cookie.slice(cookie.indexOf("=") + 1)).startsWith(`${token}.`)
              );
            } catch {
              return false;
            }
          };

          if (
            containsToken(left.issuedSessionCookie, a.token) &&
            containsToken(right.issuedSessionCookie, b.token)
          ) {
            cookieOwners.set(
              JSON.stringify([left.issuedSessionCookie, right.issuedSessionCookie]),
              receipt,
            );
          }
        }

        if (
          issuancePath &&
          record(a) &&
          record(b) &&
          a.twoFactorRedirect === true &&
          b.twoFactorRedirect === true &&
          context.sessionCookieSecret &&
          left.issuedTwoFactorCookie &&
          right.issuedTwoFactorCookie
        ) {
          const owner = emailOwners.get(
            JSON.stringify([issuancePath[1], left.signInEmail, right.signInEmail]),
          );
          const decode = (cookie: string) =>
            /^(?:__Secure-)?better-auth\.two_factor=/.test(cookie)
              ? signedCookie(cookie.slice(cookie.indexOf("=") + 1)).token
              : undefined;
          const at = decode(left.issuedTwoFactorCookie);
          const bt = decode(right.issuedTwoFactorCookie);
          const profile =
            /^\/__test\/profiles\/(two-factor-(?:skip-verification|totp-(?:fraction|negative-period|infinite-period|negative-infinite-period|large-period|nan|invalid-digits|infinite-digits|tiny-period)|trust-(?:fractional|zero-challenge|negative-challenge|zero|negative|cleanup-disabled)))\/api\/auth$/.exec(
              issuancePath[1]!,
            );

          if (
            owner &&
            at &&
            bt &&
            /^2fa-(?:[a-zA-Z0-9_-]{20}|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/.test(
              at,
            ) &&
            /^2fa-(?:[a-zA-Z0-9_-]{20}|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/.test(
              bt,
            ) &&
            profile
          ) {
            const lifetime = profile[1]!.endsWith("zero-challenge")
              ? 0
              : profile[1]!.endsWith("negative-challenge")
                ? -250
                : profile[1]!.startsWith("two-factor-trust-")
                  ? 600750
                  : 600000;
            verificationIssuances.set(JSON.stringify([at, bt]), {
              ...owner,
              left,
              right,
              authPath: issuancePath[1]!,
              lifetime,
            });
            identity(at, bt, `traces.${index}.responseBody.twoFactorRedirect`, "token");
          }
        }

        const trustPath =
          /^(\/__test\/profiles\/(two-factor-(?:skip-verification|trust-(?:fractional|zero-challenge|negative-challenge|zero|negative|cleanup-disabled)))\/api\/auth)\/(?:two-factor\/verify-(?:otp|totp|backup-code)|sign-in\/email)$/.exec(
            trace.path,
          );

        if (
          trustPath &&
          context.sessionCookieSecret &&
          record(a) &&
          record(b) &&
          record(a.user) &&
          record(b.user) &&
          typeof a.user.id === "string" &&
          typeof b.user.id === "string" &&
          typeof a.token === "string" &&
          typeof b.token === "string" &&
          issuedCookie(left.issuedSessionCookie, a.token) &&
          issuedCookie(right.issuedSessionCookie, b.token)
        ) {
          const identifier = (cookie: string | undefined, userId: string) => {
            if (!cookie || !/^(?:__Secure-)?better-auth\.trust_device=/.test(cookie)) {
              return;
            }

            const proof = signedCookie(cookie.slice(cookie.indexOf("=") + 1)).token?.split("!");

            if (proof?.length !== 2 || !proof[1]?.startsWith("trust-device-")) {
              return;
            }

            return proof[0] ===
              createHmac("sha256", context.sessionCookieSecret!)
                .update(`${userId}!${proof[1]}`)
                .digest("base64url")
              ? proof[1]
              : undefined;
          };
          const at = identifier(left.issuedTrustCookie, a.user.id);
          const bt = identifier(right.issuedTrustCookie, b.user.id);

          if (at && bt) {
            const profile = trustPath[2]!;
            const lifetime =
              profile === "two-factor-trust-zero"
                ? 0
                : profile === "two-factor-trust-negative"
                  ? -250
                  : profile === "two-factor-skip-verification"
                    ? 2592000000
                    : 1200875;
            verificationIssuances.set(JSON.stringify([at, bt]), {
              left,
              right,
              leftUser: a.user.id,
              rightUser: b.user.id,
              authPath: trustPath[1]!,
              lifetime,
              trust: true,
            });
          }
        }

        const owner =
          left.sessionCookie && right.sessionCookie
            ? cookieOwners.get(JSON.stringify([left.sessionCookie, right.sessionCookie]))
            : undefined;

        // A two-factor write can replace the authenticated session while
        // retaining its original creation time. OTP also returns the new
        // owner's token and user, which must agree with the signed cookie.
        const otpRotation = owner && trace.path === `${owner.authPath}/two-factor/verify-otp`;
        if (
          owner &&
          (trace.path === `${owner.authPath}/two-factor/enable` || otpRotation) &&
          context.sessionCookieSecret &&
          left.issuedSessionCookie &&
          right.issuedSessionCookie
        ) {
          const token = (cookie: string, issued = false) => {
            if (!sessionCookieName.test(cookie.slice(0, cookie.indexOf("=")))) return;
            const encoded = cookie.slice(cookie.indexOf("=") + 1);
            const expected = issued
              ? (context.sessionCookieSecretsByAuthPath?.[owner.authPath] ??
                context.sessionCookieSecret)
              : undefined;
            const checked = signedCookie(encoded, expected);
            if (checked.token && expected) issuedSignatureKeys.set(encoded, expected);
            return checked.token;
          };
          const at = token(left.issuedSessionCookie, true);
          const bt = token(right.issuedSessionCookie, true);
          const previous = JSON.stringify([
            token(left.sessionCookie!),
            token(right.sessionCookie!),
          ]);

          if (
            at &&
            bt &&
            (!otpRotation ||
              (record(a) &&
                record(b) &&
                a.token === at &&
                b.token === bt &&
                record(a.user) &&
                record(b.user) &&
                a.user.id === owner.leftUser &&
                b.user.id === owner.rightUser)) &&
            signedCookieIssuances.has(previous) &&
            !identities.has(`token:${at}`) &&
            !reverseIdentities.has(`token:${bt}`)
          ) {
            const receipt = { ...owner, left, right };
            const pair = JSON.stringify([at, bt]);
            issuances.set(pair, receipt);
            signedCookieIssuances.add(pair);
            cookieOwners.set(
              JSON.stringify([left.issuedSessionCookie, right.issuedSessionCookie]),
              receipt,
            );
            identity(at, bt, `traces.${index}.responseCookies`, "token");
          }
        }

        if (owner && trace.path === `${owner.authPath}/update-user`) {
          const key = JSON.stringify([owner.leftUser, owner.rightUser]);
          updates.set(key, [...(updates.get(key) ?? []), { ...owner, left, right }]);
        }
      }

      const otpChangePath = "/__test/profiles/otp-change-hooks/api/auth";
      if (
        trace.path === `${otpChangePath}/email-otp/change-email` &&
        trace.path === other.path &&
        trace.method === "POST" &&
        trace.responseStatus === other.responseStatus &&
        (trace.responseStatus === 403 || trace.responseStatus === 500) &&
        left.sessionCookie &&
        right.sessionCookie
      ) {
        // A failure in the after hook can follow a committed mailbox update.
        const owner = cookieOwners.get(JSON.stringify([left.sessionCookie, right.sessionCookie]));
        if (owner?.authPath === otpChangePath) {
          const key = JSON.stringify([owner.leftUser, owner.rightUser]);
          updates.set(key, [...(updates.get(key) ?? []), { ...owner, left, right }]);
        }
      }

      for (const [key, a] of Object.entries(left.inputDates)) {
        const b = right.inputDates[key];
        if (
          b &&
          left.inputOwner &&
          right.inputOwner &&
          left.inputOwner.field === right.inputOwner.field &&
          Math.abs(Date.parse(a) - left.startedAt - (Date.parse(b) - right.startedAt)) <= 1500
        ) {
          approveDate(
            [
              JSON.stringify([
                left.inputOwner.field,
                left.inputOwner.value,
                right.inputOwner.value,
              ]),
            ],
            key.split(".").at(-1)!,
            a,
            b,
          );
        }
      }

      collectResponseDates(trace.responseBody, other.responseBody, left, right);
    });
  }

  const tracePairs =
    record(normalizedLeft) &&
    record(normalizedRight) &&
    Array.isArray(normalizedLeft.traces) &&
    Array.isArray(normalizedRight.traces)
      ? normalizedLeft.traces.flatMap((a, index) => {
          const b = (normalizedRight.traces as unknown[])[index];
          const left = context.leftRequestWindows?.[index];
          const right = context.rightRequestWindows?.[index];

          if (
            !record(a) ||
            !record(b) ||
            !left ||
            !right ||
            a.method !== b.method ||
            typeof a.path !== "string" ||
            typeof b.path !== "string" ||
            a.path.split("?")[0] !== b.path.split("?")[0]
          ) {
            return [];
          }

          return [{ a, b, left, right, index, path: a.path.split("?")[0]! }];
        })
      : [];

  const verifiedEmailClaimPaths = new Set<string>();
  if (context.pinnedOrganizationLifecycleClock) {
    const paired = new Map(tracePairs.map((pair) => [pair.index, pair]));
    type Pair = (typeof tracePairs)[number];
    const isStep = (pair: Pair | undefined, method: string, path: string): pair is Pair =>
      pair !== undefined &&
      pair.path === path &&
      pair.a.method === method &&
      pair.a.actor === "pinned-organization" &&
      pair.b.actor === "pinned-organization" &&
      pair.a.responseStatus === 200 &&
      pair.b.responseStatus === 200;
    const precedes = (first: Pick<Pair, "left" | "right">, second: Pair) =>
      first.left.finishedAt <= second.left.startedAt &&
      first.right.finishedAt <= second.right.startedAt;
    const verifyPath = "/api/auth/verify-email";
    const verifiedClaims = z.strictObject({
      email: z.string(),
      userId: z.string().min(1),
      iat: z.number().int(),
      exp: z.number().int(),
    });
    const signedInUser = z.object({
      user: z.object({
        id: z.string(),
        email: z.string(),
        emailVerified: z.literal(true),
        updatedAt: z.string(),
      }),
    });

    for (const consumer of tracePairs) {
      if (consumer.path !== verifyPath || consumer.a.actor !== "pinned-organization") continue;
      const { index } = consumer;
      const publication = paired.get(index - 1);
      const sender = paired.get(index - 2);
      const signIn = paired.get(index + 1);
      const tokenPath = `traces.${index}.path.query.token.0`;
      if (
        !isStep(consumer, "GET", verifyPath) ||
        !isStep(sender, "POST", "/api/auth/send-verification-email") ||
        !isStep(publication, "GET", "/__test/verification-email") ||
        !isStep(signIn, "POST", "/api/auth/sign-in/email") ||
        !precedes(sender, publication) ||
        !precedes(publication, consumer) ||
        !precedes(consumer, signIn)
      ) {
        fail(tokenPath, "verification token lacks its ordered send, outbox read and consumption");
        continue;
      }

      // The control reads the actual mailbox entry. Its URL and token must
      // agree with the signed claims and the credential the client consumed.
      const evidence = { sender, publication, signIn };
      function verifiedUser(side: "left" | "right", baseURL: string) {
        const wire = side === "left" ? "a" : "b";
        const secret = context.sessionCookieSecret;
        const input = evidence.sender[side].verificationInput;
        const outbox = controlBody(evidence.publication[side], "verification-email");
        const user = signedInUser.safeParse(evidence.signIn[wire].responseBody).data?.user;
        const sendResult = evidence.sender[wire].responseBody;
        const verifyResult = consumer[wire].responseBody;
        const readPath = evidence.publication[wire].path;
        const usedPath = consumer[wire].path;
        if (
          !secret ||
          !record(input) ||
          typeof input.email !== "string" ||
          typeof outbox?.token !== "string" ||
          typeof outbox.url !== "string" ||
          !user ||
          !record(sendResult) ||
          sendResult.status !== true ||
          !record(verifyResult) ||
          verifyResult.status !== true ||
          typeof readPath !== "string" ||
          typeof usedPath !== "string"
        )
          return;
        const { token } = outbox;
        const stored = URL.parse(outbox.url);
        const read = URL.parse(readPath, baseURL);
        const used = URL.parse(usedPath, baseURL);
        const decoded = jwt(token);
        const claims = verifiedClaims.safeParse(decoded?.payload).data;
        if (
          !stored ||
          stored.origin !== new URL(baseURL).origin ||
          stored.pathname !== verifyPath ||
          stored.username ||
          stored.password ||
          stored.hash ||
          stableJSON([...stored.searchParams].sort()) !==
            stableJSON([
              ["callbackURL", "/"],
              ["token", token],
            ]) ||
          !read ||
          stableJSON([...read.searchParams]) !== stableJSON([["email", input.email]]) ||
          !used ||
          stableJSON([...used.searchParams]) !== stableJSON([["token", token]]) ||
          !decoded ||
          stableJSON(decoded.header) !== '{"alg":"HS256"}' ||
          !claims ||
          claims.email !== input.email.toLowerCase() ||
          user.email !== claims.email ||
          user.id !== claims.userId ||
          claims.exp - claims.iat !== 3600 ||
          claims.iat < Math.floor(evidence.sender[side].startedAt / 1000) ||
          claims.iat > Math.floor(evidence.sender[side].finishedAt / 1000)
        )
          return;

        const expected = createHmac("sha256", secret)
          .update(token.slice(0, token.lastIndexOf(".")))
          .digest();
        if (
          decoded.signature.length !== expected.length ||
          !timingSafeEqual(decoded.signature, expected)
        )
          return;
        return user;
      }

      const left = verifiedUser("left", context.leftBaseURL);
      const right = verifiedUser("right", context.rightBaseURL);
      if (!left || !right) {
        fail(tokenPath, "verification token lacks signed claims and its actual issuing clock");
        continue;
      }
      verifiedEmailClaimPaths.add(`${tokenPath}.payload`);
      if (
        isDate(left.updatedAt) &&
        isDate(right.updatedAt) &&
        inWindows(
          Date.parse(left.updatedAt),
          Date.parse(right.updatedAt),
          consumer.left,
          consumer.right,
        )
      ) {
        approveDate(dateOwners(left, right), "updatedAt", left.updatedAt, right.updatedAt);
      } else {
        fail(
          `traces.${signIn.index}.responseBody.user.updatedAt`,
          "user update lies outside email verification",
        );
      }
    }

    const sessionRead = z.object({
      session: z.object({
        id: z.string(),
        token: z.string(),
        userId: z.string(),
        activeOrganizationId: z.string(),
        createdAt: z.string(),
        updatedAt: z.string(),
        expiresAt: z.string(),
      }),
      user: z.object({ id: z.string() }),
    });
    for (const reader of tracePairs) {
      if (!isStep(reader, "GET", "/api/auth/get-session")) continue;
      const a = sessionRead.safeParse(reader.a.responseBody).data;
      const b = sessionRead.safeParse(reader.b.responseBody).data;
      if (!a || !b || !context.sessionCookieSecret) continue;
      const am = a.session;
      const bm = b.session;
      const pair = JSON.stringify([am.token, bm.token]);
      const issuer = issuances.get(pair);
      const authorized = (on: Pair) =>
        issuedCookie(on.left.sessionCookie, am.token, "/api/auth") &&
        issuedCookie(on.right.sessionCookie, bm.token, "/api/auth");
      if (
        !issuer ||
        !signedCookieIssuances.has(pair) ||
        issuer.authPath !== "/api/auth" ||
        issuer.leftUser !== am.userId ||
        issuer.rightUser !== bm.userId ||
        a.user.id !== am.userId ||
        b.user.id !== bm.userId ||
        !authorized(reader)
      )
        continue;
      const writer = tracePairs.findLast(
        (prior) =>
          prior.index < reader.index &&
          (isStep(prior, "POST", "/api/auth/organization/set-active") ||
            isStep(prior, "POST", "/api/auth/organization/create")) &&
          precedes(issuer, prior) &&
          precedes(prior, reader) &&
          authorized(prior),
      );
      if (!writer) continue;
      const isCreation = writer.path === "/api/auth/organization/create";
      function selects(trace: Record<string, unknown>, window: RequestWindow, target: string) {
        const response = trace.responseBody;
        const input = window.verificationInput;
        if (!record(response) || response.id !== target || !record(input)) return false;
        if (isCreation) {
          return (
            input.keepCurrentActiveOrganization !== true &&
            typeof input.name === "string" &&
            input.name === response.name &&
            typeof input.slug === "string" &&
            input.slug === response.slug
          );
        }
        return (
          input.organizationId === target ||
          (input.organizationId === undefined &&
            typeof input.organizationSlug === "string" &&
            input.organizationSlug === response.slug)
        );
      }
      if (
        !selects(writer.a, writer.left, am.activeOrganizationId) ||
        !selects(writer.b, writer.right, bm.activeOrganizationId)
      )
        continue;
      if (
        [am.createdAt, bm.createdAt, am.updatedAt, bm.updatedAt, am.expiresAt, bm.expiresAt].every(
          isDate,
        ) &&
        inWindows(Date.parse(am.createdAt), Date.parse(bm.createdAt), issuer.left, issuer.right) &&
        inWindows(
          Date.parse(am.expiresAt) - 604_800_000,
          Date.parse(bm.expiresAt) - 604_800_000,
          issuer.left,
          issuer.right,
        ) &&
        inWindows(Date.parse(am.updatedAt), Date.parse(bm.updatedAt), writer.left, writer.right)
      ) {
        approveDate(dateOwners(am, bm), "updatedAt", am.updatedAt, bm.updatedAt);
      } else {
        fail(
          `traces.${reader.index}.responseBody.session.updatedAt`,
          "session update lacks its signed organization write clock",
        );
      }
    }
  }

  // The SIWE state fixture reads rows later than the direct calls that write them.
  const siweCalls = tracePairs.filter(
    ({ a, b, path }) =>
      a.method === "POST" &&
      a.responseStatus === 200 &&
      b.responseStatus === 200 &&
      (path === "/__test/server-api/siwe-nonce" || path === "/__test/server-api/siwe-verify"),
  );
  for (const { a, b, left, right, path } of tracePairs) {
    if (path !== "/__test/siwe-state" || a.method !== "GET") continue;
    const leftState = a.responseBody;
    const rightState = b.responseBody;
    if (!record(leftState) || !record(rightState)) continue;
    for (const call of siweCalls) {
      if (call.left.finishedAt > left.startedAt || call.right.finishedAt > right.startedAt)
        continue;
      const x = call.a.responseBody;
      const y = call.b.responseBody;
      if (!record(x) || !record(y)) continue;
      if (call.path === "/__test/server-api/siwe-nonce") {
        if (typeof x.nonce !== "string" || typeof y.nonce !== "string") continue;
        const proof = (state: Record<string, unknown>, nonce: string) =>
          Array.isArray(state.proofs)
            ? state.proofs.find(
                (row) => record(row) && row.value === nonce && row.identifier === `siwe:${nonce}`,
              )
            : undefined;
        const lp = proof(leftState, x.nonce);
        const rp = proof(rightState, y.nonce);
        if (!record(lp) || !record(rp)) continue;
        collectResponseDates(lp, rp, call.left, call.right);
        if (
          isDate(lp.expiresAt) &&
          isDate(rp.expiresAt) &&
          inWindows(
            Date.parse(lp.expiresAt) - 900_000,
            Date.parse(rp.expiresAt) - 900_000,
            call.left,
            call.right,
          )
        ) {
          approveDate(dateOwners(lp, rp), "expiresAt", lp.expiresAt, rp.expiresAt);
        }
        continue;
      }
      if (
        x.success !== true ||
        y.success !== true ||
        !record(x.user) ||
        !record(y.user) ||
        typeof x.user.id !== "string" ||
        typeof y.user.id !== "string" ||
        typeof x.token !== "string" ||
        typeof y.token !== "string" ||
        !issuedCookie(call.left.issuedSessionCookie, x.token) ||
        !issuedCookie(call.right.issuedSessionCookie, y.token)
      )
        continue;
      const leftUser = x.user.id;
      const rightUser = y.user.id;
      for (const kind of ["users", "accounts", "wallets", "sessions"] as const) {
        const owned = (state: Record<string, unknown>, user: string, token: unknown) => {
          const rows = state[kind];
          if (!Array.isArray(rows)) return [];
          return rows.filter(
            (row) =>
              record(row) &&
              (kind === "users" ? row.id === user : row.userId === user) &&
              (kind !== "sessions" || row.token === token),
          );
        };
        const leftRows = owned(leftState, leftUser, x.token);
        const rightRows = owned(rightState, rightUser, y.token);
        collectResponseDates(leftRows, rightRows, call.left, call.right);
        if (kind === "sessions") {
          const ls = leftRows[0];
          const rs = rightRows[0];
          if (
            leftRows.length === 1 &&
            rightRows.length === 1 &&
            record(ls) &&
            record(rs) &&
            isDate(ls.expiresAt) &&
            isDate(rs.expiresAt) &&
            inWindows(
              Date.parse(ls.expiresAt) - 604_800_000,
              Date.parse(rs.expiresAt) - 604_800_000,
              call.left,
              call.right,
            )
          ) {
            approveDate(dateOwners(ls, rs), "expiresAt", ls.expiresAt, rs.expiresAt);
          }
        }
      }
    }
  }

  const rotationTraceActors = new Map(
    tracePairs
      .filter(
        ({ a, b, path }) =>
          path === "/api/auth/__test/secret-rotation" &&
          a.method === "POST" &&
          a.actor === b.actor &&
          a.responseStatus === 200 &&
          b.responseStatus === 200,
      )
      .map(({ a, index }) => [String(index), a.actor]),
  );

  const applicationApiKeys = new Map<string, { left: string; right: string }>();
  const apiKeyOwner = (a: Record<string, unknown>, b: Record<string, unknown>) =>
    JSON.stringify([a.id, b.id, a.referenceId, b.referenceId, a.configId, b.configId]);
  for (const pair of tracePairs) {
    if (
      pair.a.method !== "POST" ||
      pair.a.path !== pair.b.path ||
      pair.a.responseStatus !== 200 ||
      pair.b.responseStatus !== 200
    ) {
      continue;
    }

    const a = pair.a.responseBody;
    const b = pair.b.responseBody;
    if (!record(a) || !record(b)) continue;

    if (
      /^\/__test\/profiles\/api-key-storage-[^/]+\/api\/auth\/api-key\/create$/.test(pair.path) &&
      apiKeyRow(a) &&
      apiKeyRow(b) &&
      typeof a.id === "string" &&
      typeof b.id === "string" &&
      typeof a.referenceId === "string" &&
      typeof b.referenceId === "string" &&
      typeof a.key === "string" &&
      typeof b.key === "string"
    ) {
      applicationApiKeys.set(apiKeyOwner(a, b), {
        left: createHash("sha256").update(a.key).digest("base64url"),
        right: createHash("sha256").update(b.key).digest("base64url"),
      });
    } else if (
      pair.path === "/__test/api-key-storage/verify" &&
      a.valid === true &&
      b.valid === true &&
      record(a.key) &&
      record(b.key)
    ) {
      const issued = applicationApiKeys.get(apiKeyOwner(a.key, b.key));
      if (
        !issued ||
        issued.left !== pair.left.applicationApiKeyHash ||
        issued.right !== pair.right.applicationApiKeyHash
      ) {
        continue;
      }

      const owners = dateOwners(a.key, b.key);
      for (const field of ["lastRefillAt", "lastRequest", "updatedAt"]) {
        const av = a.key[field];
        const bv = b.key[field];
        if (
          isDate(av) &&
          isDate(bv) &&
          inWindows(Date.parse(av), Date.parse(bv), pair.left, pair.right)
        ) {
          approveDate(owners, field, av, bv);
        }
      }
    }
  }

  // Salesforce creates the session during the callback and issues a new
  // provider token during refresh. Both requests have their own clocks.
  const salesforceCallbacks = new Map<string, (typeof tracePairs)[number]>();
  const verifiedSalesforceCallbacks = new Set<(typeof tracePairs)[number]>();
  for (const pair of tracePairs) {
    const route =
      /^(\/__test\/profiles\/provider-batch-salesforce-family-(?:default|sandbox|custom|custom-sandbox|empty|empty-sandbox)\/api\/auth)\/(callback\/salesforce|get-session|refresh-token)$/.exec(
        pair.path,
      );
    if (!route || !context.sessionCookieSecret) continue;
    const authPath = route[1]!;
    const operation = route[2]!;
    if (operation === "callback/salesforce") {
      if (
        pair.a.method === "GET" &&
        pair.a.responseStatus === 302 &&
        pair.b.responseStatus === 302
      ) {
        salesforceCallbacks.set(authPath, pair);
      }
      continue;
    }

    const source = salesforceCallbacks.get(authPath);
    const a = pair.a.responseBody;
    const b = pair.b.responseBody;
    if (
      !source ||
      !source.left.issuedSessionCookie ||
      !source.right.issuedSessionCookie ||
      pair.left.sessionCookie !== source.left.issuedSessionCookie ||
      pair.right.sessionCookie !== source.right.issuedSessionCookie ||
      pair.left.startedAt < source.left.finishedAt ||
      pair.right.startedAt < source.right.finishedAt ||
      pair.a.responseStatus !== 200 ||
      pair.b.responseStatus !== 200 ||
      !record(a) ||
      !record(b)
    )
      continue;

    if (
      operation === "get-session" &&
      pair.a.method === "GET" &&
      record(a.session) &&
      record(b.session) &&
      record(a.user) &&
      record(b.user) &&
      a.user.id === a.session.userId &&
      b.user.id === b.session.userId &&
      typeof a.session.token === "string" &&
      typeof b.session.token === "string" &&
      issuedCookie(source.left.issuedSessionCookie, a.session.token, authPath) &&
      issuedCookie(source.right.issuedSessionCookie, b.session.token, authPath)
    ) {
      verifiedSalesforceCallbacks.add(source);
      collectResponseDates(a, b, source.left, source.right);
    }

    const field = "accessTokenExpiresAt";
    if (
      operation === "refresh-token" &&
      verifiedSalesforceCallbacks.has(source) &&
      pair.a.method === "POST" &&
      a.accessToken === "family-refreshed-access" &&
      b.accessToken === "family-refreshed-access" &&
      isDate(a[field]) &&
      isDate(b[field])
    ) {
      const owners = [physicalOwner(a, b)];
      const av = a[field];
      const bv = b[field];
      if (
        inWindows(Date.parse(av) - 3_600_000, Date.parse(bv) - 3_600_000, pair.left, pair.right)
      ) {
        approveDate(owners, field, av, bv);
      } else {
        invalidPhysicalDates.add(dateKey(owners[0]!, field, av, bv));
      }
    }
  }

  const invitationLifetime = context.organizationInvitationLifetimeMs;
  if (invitationLifetime !== undefined) {
    const authPath =
      context.organizationInvitationAuthPath ?? "/__test/profiles/org-invite-life/api/auth";
    for (const { a, b, path, left, right } of tracePairs) {
      if (
        path !== `${authPath}/organization/invite-member` ||
        a.method !== "POST" ||
        a.responseStatus !== 200 ||
        b.responseStatus !== 200 ||
        !record(a.responseBody) ||
        !record(b.responseBody)
      )
        continue;
      const issued = a.responseBody;
      const matched = b.responseBody;
      if (
        typeof issued.id !== "string" ||
        typeof matched.id !== "string" ||
        typeof issued.organizationId !== "string" ||
        typeof matched.organizationId !== "string" ||
        typeof issued.email !== "string" ||
        typeof matched.email !== "string" ||
        !isDate(issued.expiresAt) ||
        !isDate(matched.expiresAt)
      )
        continue;
      const owners = dateOwners(issued, matched);
      if (
        inWindows(
          Date.parse(issued.expiresAt) - invitationLifetime,
          Date.parse(matched.expiresAt) - invitationLifetime,
          left,
          right,
        )
      ) {
        approveDate(owners, "expiresAt", issued.expiresAt, matched.expiresAt);
      } else {
        for (const owner of owners) {
          invalidPhysicalDates.add(
            dateKey(owner, "expiresAt", issued.expiresAt, matched.expiresAt),
          );
        }
      }
    }
  }

  // Accepted empty server token inputs are literals, not issued credentials.
  // Admit only its original hook-frame copies from an intact transport receipt.
  const emptyServerTokenInputs = new Set<string>();
  const serverTokenFrame = (value: unknown) => {
    if (!record(value)) return;
    const current = record(value.current) ? value.current : undefined;
    return stableJSON({
      stage: value.stage,
      path: value.path,
      headers: value.headers,
      body: value.body,
      current: current && { path: current.path, headers: current.headers, body: current.body },
    });
  };
  for (const producer of tracePairs) {
    const receipts = [producer.left.logicalEndpoint, producer.right.logicalEndpoint];
    if (
      !/^\/__test\/server-dispatch(?:-cache)?\/call$/.test(producer.path) ||
      producer.a.method !== "POST" ||
      producer.a.responseStatus !== 200 ||
      producer.b.responseStatus !== 200 ||
      !receipts.every(
        (receipt) =>
          receipt &&
          createHash("sha256").update(JSON.stringify(receipt.response)).digest("hex") ===
            receipt.digest &&
          record(receipt.input) &&
          record(receipt.input.body) &&
          receipt.input.body.token === "" &&
          ((receipt.input.operation === "revokeSession" &&
            record(receipt.input.headers) &&
            typeof receipt.input.headers.cookie === "string") ||
            (receipt.input.operation === "resetPassword" &&
              typeof receipt.input.body.newPassword === "string" &&
              record(receipt.input.query) &&
              typeof receipt.input.query.token === "string" &&
              receipt.input.query.token.length > 0)),
      )
    ) {
      continue;
    }
    const leftInput = receipts[0]!.input as Record<string, unknown>;
    const rightInput = receipts[1]!.input as Record<string, unknown>;
    if (leftInput.operation !== rightInput.operation) continue;
    const endpointPath =
      leftInput.operation === "resetPassword" ? "/reset-password" : "/revoke-session";
    const left = normalizeClientValue(receipts[0]!.response);
    const right = normalizeClientValue(receipts[1]!.response);
    const successful = (value: unknown) =>
      record(value) &&
      record(value.result) &&
      value.result.ok === true &&
      record(value.result.value) &&
      record(value.result.value.response) &&
      value.result.value.response.status === true &&
      Array.isArray(value.events);
    if (!successful(left) || !successful(right) || !record(left) || !record(right)) continue;
    const leftEvents = left.events as unknown[];
    const rightEvents = right.events as unknown[];
    if (leftEvents.length !== rightEvents.length) continue;
    const frames = leftEvents.flatMap((event, index) => {
      const other = rightEvents[index];
      return record(event) &&
        record(other) &&
        event.path === endpointPath &&
        other.path === endpointPath
        ? [{ left: serverTokenFrame(event), right: serverTokenFrame(other) }]
        : [];
    });
    const collect = (a: unknown, b: unknown, path: string) => {
      if (record(a) && record(b)) {
        if (
          /\.events\.\d+$/.test(path) &&
          frames.some(
            (frame) => serverTokenFrame(a) === frame.left && serverTokenFrame(b) === frame.right,
          )
        ) {
          if (record(a.body) && record(b.body) && a.body.token === "" && b.body.token === "") {
            emptyServerTokenInputs.add(`${path}.body.token`);
          }
          if (
            record(a.current) &&
            record(b.current) &&
            record(a.current.body) &&
            record(b.current.body) &&
            a.current.body.token === "" &&
            b.current.body.token === ""
          ) {
            emptyServerTokenInputs.add(`${path}.current.body.token`);
          }
        }
        for (const key of Object.keys(a)) {
          if (Object.hasOwn(b, key)) collect(a[key], b[key], path ? `${path}.${key}` : key);
        }
      } else if (Array.isArray(a) && Array.isArray(b)) {
        a.forEach((item, index) => collect(item, b[index], `${path}.${index}`));
      }
    };
    collect(normalizedLeft, normalizedRight, "");
  }

  // Direct server calls publish headers inside their logical response. Bind a
  // real rotation or credential sign-in to its original transport receipt and
  // a later authenticated browser read. Sign-in also requires its previously
  // observed mailbox owner; a copied token/header cannot authorize itself.
  const primaryCookie = (raw: unknown) => {
    if (typeof raw !== "string") return;
    const matches = [...raw.matchAll(/(?:^|;\s*|,\s*)(better-auth\.session_token)=([^;,\s]*)/g)];
    return matches.length === 1 ? `${matches[0]![1]}=${matches[0]![2]}` : undefined;
  };
  for (const producer of tracePairs) {
    const profile = /^\/__test\/(server-dispatch(?:-cache)?)\/call$/.exec(producer.path);
    const left = producer.left.logicalEndpoint;
    const right = producer.right.logicalEndpoint;
    if (
      !profile ||
      producer.a.method !== "POST" ||
      producer.a.responseStatus !== 200 ||
      producer.b.responseStatus !== 200 ||
      !left ||
      !right
    ) {
      continue;
    }
    const authentic = (receipt: NonNullable<RequestWindow["logicalEndpoint"]>) =>
      createHash("sha256").update(JSON.stringify(receipt.response)).digest("hex") ===
      receipt.digest;
    if (
      !authentic(left) ||
      !authentic(right) ||
      !record(left.input) ||
      !record(right.input) ||
      left.input.operation !== right.input.operation ||
      !["changePassword", "signInEmail", "signUpEmail"].includes(left.input.operation as string) ||
      !record(left.input.body) ||
      !record(right.input.body)
    ) {
      continue;
    }
    const authPath = `/__test/profiles/${profile[1]}/api/auth`;
    const credentialSignIn = left.input.operation === "signInEmail";
    const credentialSignup = left.input.operation === "signUpEmail";
    let previousLeft: ReturnType<typeof signedCookie> | undefined;
    let previousRight: ReturnType<typeof signedCookie> | undefined;
    let owner: { leftUser: string; rightUser: string } | undefined;
    if (credentialSignIn) {
      if (
        typeof left.input.body.email !== "string" ||
        typeof right.input.body.email !== "string" ||
        typeof left.input.body.password !== "string" ||
        typeof right.input.body.password !== "string" ||
        left.input.body.rememberMe !== right.input.body.rememberMe
      ) {
        continue;
      }
      owner = emailOwners.get(
        JSON.stringify([
          authPath,
          left.input.body.email.toLowerCase(),
          right.input.body.email.toLowerCase(),
        ]),
      );
    } else if (!credentialSignup) {
      if (
        left.input.body.revokeOtherSessions !== true ||
        right.input.body.revokeOtherSessions !== true ||
        !record(left.input.headers) ||
        !record(right.input.headers)
      ) {
        continue;
      }
      const incomingLeft = primaryCookie(left.input.headers.cookie);
      const incomingRight = primaryCookie(right.input.headers.cookie);
      if (!incomingLeft || !incomingRight) continue;
      previousLeft = signedCookie(incomingLeft.slice(incomingLeft.indexOf("=") + 1));
      previousRight = signedCookie(incomingRight.slice(incomingRight.indexOf("=") + 1));
      if (previousLeft.error || previousRight.error) continue;
      const previousPair = JSON.stringify([previousLeft.token, previousRight.token]);
      const rotationOwner = issuances.get(previousPair);
      if (
        !rotationOwner ||
        rotationOwner.authPath !== authPath ||
        !signedCookieIssuances.has(previousPair)
      ) {
        continue;
      }
      owner = rotationOwner;
    }
    if (!owner && !credentialSignup) continue;
    const returned = (response: unknown) => {
      if (
        !record(response) ||
        !record(response.result) ||
        response.result.ok !== true ||
        !record(response.result.value) ||
        !record(response.result.value.response) ||
        !record(response.result.value.response.user) ||
        !record(response.result.value.headers)
      ) {
        return;
      }
      return response.result.value;
    };
    const a = returned(left.response);
    const b = returned(right.response);
    if (!a || !b) continue;
    const outputLeft = a.response as Record<string, unknown>;
    const outputRight = b.response as Record<string, unknown>;
    if (credentialSignup) {
      const valid = (input: Record<string, unknown>, output: Record<string, unknown>) => {
        if (!record(input.body) || !record(output.user)) return false;
        return (
          typeof input.body.email === "string" &&
          typeof input.body.name === "string" &&
          typeof input.body.password === "string" &&
          typeof output.user.id === "string" &&
          output.user.email === input.body.email.toLowerCase() &&
          output.user.name === input.body.name &&
          output.user.emailVerified === false
        );
      };
      if (
        !valid(left.input, outputLeft) ||
        !valid(right.input, outputRight) ||
        (left.input.body as Record<string, unknown>).rememberMe !==
          (right.input.body as Record<string, unknown>).rememberMe
      ) {
        continue;
      }
      owner = {
        leftUser: (outputLeft.user as { id: string }).id,
        rightUser: (outputRight.user as { id: string }).id,
      };
    }
    if (!owner) continue;
    const at = outputLeft.token;
    const bt = outputRight.token;
    const issuedLeft = primaryCookie((a.headers as Record<string, unknown>)["set-cookie"]);
    const issuedRight = primaryCookie((b.headers as Record<string, unknown>)["set-cookie"]);
    if (
      typeof at !== "string" ||
      typeof bt !== "string" ||
      at === previousLeft?.token ||
      bt === previousRight?.token ||
      (outputLeft.user as Record<string, unknown>).id !== owner.leftUser ||
      (outputRight.user as Record<string, unknown>).id !== owner.rightUser ||
      !issuedCookie(issuedLeft, at, authPath) ||
      !issuedCookie(issuedRight, bt, authPath)
    ) {
      continue;
    }
    const observer = tracePairs.find((read) => {
      if (
        read.path !== `${authPath}/get-session` ||
        read.a.method !== "GET" ||
        read.a.responseStatus !== 200 ||
        read.b.responseStatus !== 200 ||
        read.left.startedAt < producer.left.finishedAt ||
        read.right.startedAt < producer.right.finishedAt ||
        !issuedCookie(read.left.sessionCookie, at, authPath) ||
        !issuedCookie(read.right.sessionCookie, bt, authPath)
      ) {
        return false;
      }
      const valid = (body: unknown, token: string, userId: string, window: RequestWindow) =>
        record(body) &&
        record(body.user) &&
        record(body.session) &&
        body.user.id === userId &&
        body.session.userId === userId &&
        body.session.token === token &&
        isDate(body.session.createdAt) &&
        Date.parse(body.session.createdAt) >= window.startedAt - 5 &&
        Date.parse(body.session.createdAt) <= window.finishedAt &&
        isDate(body.session.expiresAt) &&
        Date.parse(body.session.expiresAt) > window.finishedAt;
      return (
        valid(read.a.responseBody, at, owner.leftUser, producer.left) &&
        valid(read.b.responseBody, bt, owner.rightUser, producer.right)
      );
    });
    if (!observer) continue;
    if (credentialSignup) {
      const stored = (
        observations: readonly PhysicalObservation[] | undefined,
        userId: string,
        email: unknown,
        token: string,
        browser: unknown,
        window: RequestWindow,
      ) =>
        observations?.some((observation) => {
          const body = observation.body;
          if (
            observation.kind !== "session" ||
            observation.owner !== userId ||
            observation.digest !==
              createHash("sha256").update(JSON.stringify(body)).digest("hex") ||
            !record(body) ||
            !record(body.user) ||
            body.user.id !== userId ||
            body.user.email !== email ||
            !isDate(body.user.createdAt) ||
            Date.parse(body.user.createdAt) < window.startedAt - 5 ||
            Date.parse(body.user.createdAt) > window.finishedAt ||
            !Array.isArray(body.accounts) ||
            !Array.isArray(body.sessions) ||
            !record(browser) ||
            !record(browser.session)
          ) {
            return false;
          }
          return (
            body.accounts.some(
              (account) =>
                record(account) &&
                account.providerId === "credential" &&
                account.accountId === userId &&
                account.userId === userId,
            ) &&
            body.sessions.some(
              (session) =>
                record(session) &&
                session.id === (browser.session as Record<string, unknown>).id &&
                session.token === token &&
                session.userId === userId &&
                session.expiresAt === (browser.session as Record<string, unknown>).expiresAt,
            )
          );
        });
      if (
        !stored(
          context.leftPhysicalObservations,
          owner.leftUser,
          (outputLeft.user as Record<string, unknown>).email,
          at,
          observer.a.responseBody,
          producer.left,
        ) ||
        !stored(
          context.rightPhysicalObservations,
          owner.rightUser,
          (outputRight.user as Record<string, unknown>).email,
          bt,
          observer.b.responseBody,
          producer.right,
        )
      ) {
        continue;
      }
    }
    const receipt = {
      left: producer.left,
      right: producer.right,
      leftUser: owner.leftUser,
      rightUser: owner.rightUser,
      authPath,
    };
    const pair = JSON.stringify([at, bt]);
    issuances.set(pair, receipt);
    signedCookieIssuances.add(pair);
    cookieOwners.set(JSON.stringify([issuedLeft, issuedRight]), receipt);
    identity(
      at,
      bt,
      `${producer.path}.${credentialSignup ? "signUpEmail" : credentialSignIn ? "signInEmail" : "rotation"}`,
      "token",
    );
    collectResponseDates(
      observer.a.responseBody,
      observer.b.responseBody,
      producer.left,
      producer.right,
    );
  }

  // Pinned org-member-addition uses default persisted seven-day sessions.
  // createOrganization updates only the authenticated token's active organization
  // (crud-org.mjs / adapter.mjs). A later public get-session supplies the complete
  // row; its old updatedAt belongs to that write, never to the read's clock.
  const additionAuthPath = "/__test/profiles/org-member-addition/api/auth";
  for (const observer of tracePairs) {
    if (
      observer.path !== `${additionAuthPath}/get-session` ||
      observer.a.method !== "GET" ||
      observer.a.responseStatus !== 200 ||
      observer.b.responseStatus !== 200
    ) {
      continue;
    }
    const a = observer.a.responseBody;
    const b = observer.b.responseBody;
    if (
      !record(a) ||
      !record(b) ||
      !record(a.session) ||
      !record(b.session) ||
      !record(a.user) ||
      !record(b.user)
    ) {
      continue;
    }
    const am = a.session;
    const bm = b.session;
    const pair = JSON.stringify([am.token, bm.token]);
    const issuer = issuances.get(pair);
    if (
      !issuer ||
      !signedCookieIssuances.has(pair) ||
      issuer.authPath !== additionAuthPath ||
      am.userId !== issuer.leftUser ||
      bm.userId !== issuer.rightUser ||
      a.user.id !== am.userId ||
      b.user.id !== bm.userId ||
      typeof am.token !== "string" ||
      typeof bm.token !== "string" ||
      !issuedCookie(observer.left.sessionCookie, am.token, additionAuthPath) ||
      !issuedCookie(observer.right.sessionCookie, bm.token, additionAuthPath)
    ) {
      continue;
    }

    const producer = tracePairs.findLast((candidate) => {
      const ac = candidate.a.responseBody;
      const bc = candidate.b.responseBody;
      return (
        candidate.path === `${additionAuthPath}/organization/create` &&
        candidate.a.method === "POST" &&
        candidate.a.responseStatus === 200 &&
        candidate.b.responseStatus === 200 &&
        candidate.left.startedAt >= issuer.left.finishedAt &&
        candidate.right.startedAt >= issuer.right.finishedAt &&
        candidate.left.finishedAt <= observer.left.startedAt &&
        candidate.right.finishedAt <= observer.right.startedAt &&
        issuedCookie(candidate.left.sessionCookie, am.token as string, additionAuthPath) &&
        issuedCookie(candidate.right.sessionCookie, bm.token as string, additionAuthPath) &&
        record(ac) &&
        record(bc) &&
        typeof ac.id === "string" &&
        typeof bc.id === "string" &&
        am.activeOrganizationId === ac.id &&
        bm.activeOrganizationId === bc.id &&
        Array.isArray(ac.members) &&
        Array.isArray(bc.members) &&
        ac.members.some(
          (member) =>
            record(member) && member.userId === am.userId && member.organizationId === ac.id,
        ) &&
        bc.members.some(
          (member) =>
            record(member) && member.userId === bm.userId && member.organizationId === bc.id,
        )
      );
    });
    if (!producer) continue;
    const owners = dateOwners(am, bm);
    const lifecycle =
      isDate(am.createdAt) &&
      isDate(bm.createdAt) &&
      isDate(am.expiresAt) &&
      isDate(bm.expiresAt) &&
      inWindows(Date.parse(am.createdAt), Date.parse(bm.createdAt), issuer.left, issuer.right) &&
      inWindows(
        Date.parse(am.expiresAt) - 604800000,
        Date.parse(bm.expiresAt) - 604800000,
        issuer.left,
        issuer.right,
      );
    if (
      lifecycle &&
      isDate(am.updatedAt) &&
      isDate(bm.updatedAt) &&
      inWindows(Date.parse(am.updatedAt), Date.parse(bm.updatedAt), producer.left, producer.right)
    ) {
      approveDate(owners, "updatedAt", am.updatedAt, bm.updatedAt);
    } else {
      // A matching signed owner is insufficient when its row's lifecycle or
      // mutation clock is invalid, even if the generic scenario clock is close.
      for (const field of ["createdAt", "expiresAt", "updatedAt"]) {
        if (isDate(am[field]) && isDate(bm[field])) {
          for (const owner of owners) {
            invalidPhysicalDates.add(dateKey(owner, field, am[field], bm[field]));
          }
        }
      }
    }
  }

  if (context.reactOrganizationSessionClock) {
    const authPath = "/api/auth";
    const sessionRow = z.object({
      session: z.object({
        id: z.string().min(1),
        token: z.string().min(1),
        userId: z.string().min(1),
        activeOrganizationId: z.string().nullish(),
        createdAt: z.string(),
        updatedAt: z.string(),
        expiresAt: z.string(),
      }),
      user: z.object({ id: z.string() }),
    });
    type SessionRow = z.infer<typeof sessionRow>["session"];
    const sameSession = (a: SessionRow, b: SessionRow) =>
      a.id === b.id && a.token === b.token && a.userId === b.userId;
    const precedes = (
      first: { left: RequestWindow; right: RequestWindow },
      second: { left: RequestWindow; right: RequestWindow },
    ) =>
      first.left.finishedAt <= second.left.startedAt &&
      first.right.finishedAt <= second.right.startedAt;
    const reactTraces = tracePairs.filter(
      ({ a, b }) =>
        a.actor === "react" &&
        b.actor === "react" &&
        a.responseStatus === 200 &&
        b.responseStatus === 200,
    );
    const reads = reactTraces.flatMap((trace) => {
      if (trace.path !== `${authPath}/get-session` || trace.a.method !== "GET") return [];
      const a = sessionRow.safeParse(trace.a.responseBody);
      const b = sessionRow.safeParse(trace.b.responseBody);
      return a.success && b.success ? [{ trace, a: a.data, b: b.data }] : [];
    });
    const writes = reactTraces.filter(
      ({ a, path }) =>
        a.method === "POST" &&
        (path === `${authPath}/organization/create` || path === `${authPath}/organization/delete`),
    );
    const transition = (
      path: string,
      window: RequestWindow,
      response: unknown,
      before: SessionRow,
      after: SessionRow,
    ) => {
      const input = window.organizationSessionWrite;
      if (!input || !record(response) || typeof response.id !== "string") return false;
      if (path === `${authPath}/organization/create` && input.kind === "create") {
        return (
          before.activeOrganizationId == null &&
          after.activeOrganizationId === response.id &&
          input.name === response.name &&
          input.slug === response.slug &&
          Array.isArray(response.members) &&
          response.members.some(
            (member) =>
              record(member) &&
              member.userId === after.userId &&
              member.organizationId === response.id &&
              member.role === "owner",
          )
        );
      }
      return (
        path === `${authPath}/organization/delete` &&
        input.kind === "delete" &&
        input.organizationId === response.id &&
        before.activeOrganizationId === response.id &&
        after.activeOrganizationId === null
      );
    };

    for (const { trace, a, b } of reads) {
      const am = a.session;
      const bm = b.session;
      const pair = JSON.stringify([am.token, bm.token]);
      const issuer = issuances.get(pair);
      const followsSession = (candidate: (typeof reads)[number]) =>
        sameSession(candidate.a.session, am) && sameSession(candidate.b.session, bm);
      const producer = writes.findLast(
        (candidate) =>
          candidate.index < trace.index &&
          precedes(candidate, trace) &&
          (!issuer || precedes(issuer, candidate)),
      );
      if (!producer) {
        const previous = reads.findLast(
          (candidate) =>
            candidate.trace.index < trace.index &&
            followsSession(candidate) &&
            precedes(candidate.trace, trace),
        );
        if (
          previous &&
          (previous.a.session.activeOrganizationId !== am.activeOrganizationId ||
            previous.b.session.activeOrganizationId !== bm.activeOrganizationId)
        ) {
          fail(
            `traces.${trace.index}.responseBody.session.updatedAt`,
            "React session organization changed without an observed write",
          );
        }
        continue;
      }
      const previous = reads.findLast(
        (candidate) =>
          candidate.trace.index < producer.index &&
          followsSession(candidate) &&
          precedes(candidate.trace, producer),
      );
      const provesSession = (receipt: (typeof tracePairs)[number]) =>
        issuedCookie(receipt.left.sessionCookie, am.token, authPath) &&
        issuedCookie(receipt.right.sessionCookie, bm.token, authPath);
      const dates = [
        am.createdAt,
        bm.createdAt,
        am.expiresAt,
        bm.expiresAt,
        am.updatedAt,
        bm.updatedAt,
      ];
      if (
        issuer?.authPath !== authPath ||
        !signedCookieIssuances.has(pair) ||
        issuer.leftUser !== am.userId ||
        issuer.rightUser !== bm.userId ||
        a.user.id !== am.userId ||
        b.user.id !== bm.userId ||
        !previous ||
        previous.a.user.id !== am.userId ||
        previous.b.user.id !== bm.userId ||
        !provesSession(previous.trace) ||
        !provesSession(producer) ||
        !provesSession(trace) ||
        !transition(
          producer.path,
          producer.left,
          producer.a.responseBody,
          previous.a.session,
          am,
        ) ||
        !transition(
          producer.path,
          producer.right,
          producer.b.responseBody,
          previous.b.session,
          bm,
        ) ||
        !dates.every(isDate) ||
        !isDate(previous.a.session.updatedAt) ||
        !isDate(previous.b.session.updatedAt) ||
        am.createdAt !== previous.a.session.createdAt ||
        bm.createdAt !== previous.b.session.createdAt ||
        am.expiresAt !== previous.a.session.expiresAt ||
        bm.expiresAt !== previous.b.session.expiresAt ||
        !inWindows(Date.parse(am.createdAt), Date.parse(bm.createdAt), issuer.left, issuer.right) ||
        !inWindows(
          Date.parse(am.expiresAt) - 604800000,
          Date.parse(bm.expiresAt) - 604800000,
          issuer.left,
          issuer.right,
        ) ||
        Date.parse(am.updatedAt) <= Date.parse(previous.a.session.updatedAt) ||
        Date.parse(bm.updatedAt) <= Date.parse(previous.b.session.updatedAt) ||
        !inWindows(
          Date.parse(am.updatedAt),
          Date.parse(bm.updatedAt),
          producer.left,
          producer.right,
        )
      ) {
        fail(
          `traces.${trace.index}.responseBody.session.updatedAt`,
          "React session update lacks its signed organization write clock",
        );
        continue;
      }
      approveDate(dateOwners(am, bm), "updatedAt", am.updatedAt, bm.updatedAt);
    }
  }

  function controlBody(
    window: RequestWindow,
    kind: NonNullable<RequestWindow["controlObservation"]>["kind"],
  ) {
    const observation = window.controlObservation;
    return observation?.kind === kind &&
      record(observation.body) &&
      observation.digest ===
        createHash("sha256").update(JSON.stringify(observation.body)).digest("hex")
      ? observation.body
      : undefined;
  }

  // The disabled and rejected links both commit a credential account and a
  // session. The later reads retain the timestamps of those writes.
  if (context.anonymousCancellationClock) {
    const statePath = "/__test/anonymous/state";
    const defaultSessionLifetime = 604_800_000;
    const stateReads = tracePairs.filter(
      ({ a, b, path }) =>
        path === statePath &&
        a.method === "GET" &&
        a.responseStatus === 200 &&
        b.responseStatus === 200,
    );
    for (const [mode, actor, status, observation] of [
      ["disabled", "disabled", 200, "afterDisabled"],
      ["link-error", "errors", 403, "afterError"],
    ] as const) {
      const authPath = `/__test/profiles/anonymous-${mode}/api/auth`;
      const signup = tracePairs.find(
        ({ a, b, path }) =>
          path === `${authPath}/sign-up/email` &&
          a.method === "POST" &&
          a.actor === actor &&
          b.actor === actor &&
          a.responseStatus === status &&
          b.responseStatus === status,
      );
      const issuance = tracePairs.find(
        ({ a, b, path }) =>
          path === `${authPath}/sign-in/anonymous` &&
          a.method === "POST" &&
          a.actor === actor &&
          b.actor === actor &&
          a.responseStatus === 200 &&
          b.responseStatus === 200,
      );
      const before = signup && stateReads.findLast(({ index }) => index < signup.index);
      const after = signup && stateReads.find(({ index }) => index === signup.index + 1);
      const failurePath = `observation.${observation}`;
      if (!signup || !issuance || !before || !after || issuance.index >= before.index) {
        fail(failurePath, "anonymous link lacks its issuance and bracketing state reads");
        continue;
      }

      const evidence = { signup, issuance, before, after };
      function rows(side: "left" | "right") {
        const wire = side === "left" ? "a" : "b";
        const signIn = evidence.issuance[wire].responseBody;
        const response = evidence.signup[wire].responseBody;
        const issued = evidence.issuance[side];
        const linked = evidence.signup[side];
        const beforeRead = evidence.before[side];
        const afterRead = evidence.after[side];
        const prior = controlBody(beforeRead, "anonymous");
        const current = controlBody(afterRead, "anonymous");
        if (
          !prior ||
          !current ||
          issued.finishedAt > beforeRead.startedAt ||
          beforeRead.finishedAt > linked.startedAt ||
          linked.finishedAt > afterRead.startedAt ||
          !Array.isArray(prior.events) ||
          !Array.isArray(current.events) ||
          current.events.length !== prior.events.length + 1 ||
          !record(signIn) ||
          !record(signIn.user) ||
          typeof signIn.token !== "string" ||
          !context.sessionCookieSecret ||
          issued.issuedSessionCookie !== linked.sessionCookie ||
          !issuedCookie(issued.issuedSessionCookie, signIn.token, authPath) ||
          !record(response)
        )
          return;

        // The callback identifies the committed session even when signup
        // returns the application's error instead of its normal JSON result.
        const event: unknown = current.events.at(-1);
        if (
          !record(event) ||
          event.mode !== mode ||
          event.path !== "/sign-up/email" ||
          !record(event.anonymousUser) ||
          !record(event.newUser)
        )
          return;
        const original = event.anonymousUser;
        const upgrade = event.newUser;
        const responseUser = record(response.user) ? response.user : undefined;
        if (
          !record(original.user) ||
          !record(original.session) ||
          !record(upgrade.user) ||
          !record(upgrade.session) ||
          typeof original.user.id !== "string" ||
          original.user.id !== signIn.user.id ||
          original.session.token !== signIn.token ||
          original.session.userId !== original.user.id ||
          typeof upgrade.user.id !== "string" ||
          upgrade.user.id === original.user.id ||
          typeof upgrade.session.token !== "string" ||
          upgrade.session.userId !== upgrade.user.id ||
          !issuedCookie(linked.issuedSessionCookie, upgrade.session.token, authPath) ||
          (status === 200
            ? !responseUser ||
              responseUser.id !== upgrade.user.id ||
              response.token !== upgrade.session.token
            : response.code !== "APPLICATION_LINK_DENIED")
        )
          return;

        function row(
          state: Record<string, unknown>,
          table: string,
          match: (value: Record<string, unknown>) => boolean,
        ) {
          const values = state[table];
          if (!Array.isArray(values)) return;
          const matches = values.filter(record).filter(match);
          return matches.length === 1 ? matches[0] : undefined;
        }
        const matchingSession =
          (eventSession: Record<string, unknown>) => (value: Record<string, unknown>) =>
            typeof eventSession.id === "string" &&
            ["id", "userId", "token", "createdAt", "updatedAt", "expiresAt"].every(
              (field) => value[field] === eventSession[field],
            );
        const oldSession = row(current, "sessions", matchingSession(original.session));
        const newSession = row(current, "sessions", matchingSession(upgrade.session));
        const upgradedUser = upgrade.user;
        const newUser = row(current, "users", (value) => value.id === upgradedUser.id);
        const account = row(
          current,
          "accounts",
          (value) =>
            typeof value.id === "string" &&
            value.userId === upgradedUser.id &&
            value.accountId === upgradedUser.id &&
            value.providerId === "credential",
        );
        if (
          !oldSession ||
          !newSession ||
          !newUser ||
          !account ||
          !row(prior, "sessions", matchingSession(original.session)) ||
          !Array.isArray(prior.sessions) ||
          prior.sessions.some((value) => record(value) && value.id === newSession.id) ||
          !Array.isArray(prior.users) ||
          prior.users.some((value) => record(value) && value.id === newUser.id) ||
          !Array.isArray(prior.accounts) ||
          prior.accounts.some((value) => record(value) && value.id === account.id) ||
          ["createdAt", "updatedAt"].some((field) => newUser[field] !== upgradedUser[field]) ||
          (status === 200 &&
            ["createdAt", "updatedAt"].some((field) => newUser[field] !== responseUser?.[field]))
        )
          return;
        return { oldSession, newSession, newUser, account };
      }

      const left = rows("left");
      const right = rows("right");
      if (!left || !right) {
        fail(
          failurePath,
          "anonymous link state does not identify the retained issuance and committed signup",
        );
        continue;
      }
      for (const kind of ["oldSession", "newSession", "newUser", "account"] as const) {
        const a = left[kind];
        const b = right[kind];
        const producer = kind === "oldSession" ? issuance : signup;
        const fields = kind.endsWith("Session")
          ? ["createdAt", "updatedAt", "expiresAt"]
          : ["createdAt", "updatedAt"];
        for (const field of fields) {
          const av = a[field];
          const bv = b[field];
          // Better Auth samples the expiry and creation clocks separately.
          const offset = field === "expiresAt" ? defaultSessionLifetime : 0;
          if (
            !isDate(av) ||
            !isDate(bv) ||
            !inWindows(
              Date.parse(av) - offset,
              Date.parse(bv) - offset,
              producer.left,
              producer.right,
            )
          ) {
            fail(failurePath, `anonymous link ${kind}.${field} lies outside its write request`);
            continue;
          }
          approveDate(dateOwners(a, b), field, av, bv);
        }
        if (kind.endsWith("Session")) {
          const lifetime = (session: Record<string, unknown>) =>
            Date.parse(String(session.expiresAt)) - Date.parse(String(session.createdAt));
          if (Math.abs(lifetime(a) - lifetime(b)) > 1500) {
            fail(failurePath, `anonymous link ${kind} lifetime differs`);
          }
        }
      }
    }
  }

  function keyringOverrideToken(window: RequestWindow, profile: string): string | undefined {
    const input = window.jwtKeyringInput;
    if (
      input?.profile !== profile ||
      input.operation !== "api-sign-overrides" ||
      input.absentRequest !== true
    ) {
      return undefined;
    }
    const response = controlBody(window, "jwt-keyring");
    return typeof response?.token === "string" ? response.token : undefined;
  }

  function verifyKeyringToken(token: string, key: Record<string, unknown>, algorithm: string) {
    const decoded = jwt(token);
    if (
      decoded?.header.kid !== key.kid ||
      decoded?.header.alg !== algorithm ||
      key.d !== undefined
    ) {
      return undefined;
    }
    try {
      const input = token.slice(0, token.lastIndexOf("."));
      if (
        verify(
          algorithm === "RS256" ? "RSA-SHA256" : null,
          Buffer.from(input),
          createPublicKey({ key: key as JsonWebKey, format: "jwk" }),
          decoded.signature,
        )
      ) {
        return decoded.payload;
      }
    } catch {
      return undefined;
    }
  }

  // Match generated claims against the actual signing request and published key.
  const keyringClaimReceipts: { left: string; right: string }[] = [];
  const claimProfile = "jwt-keyring-claims";
  for (const signing of tracePairs) {
    if (
      signing.path !== "/__test/jwt-keyring" ||
      signing.a.method !== "POST" ||
      signing.a.responseStatus !== 200 ||
      signing.b.responseStatus !== 200
    ) {
      continue;
    }
    const claims = (window: RequestWindow, side: "a" | "b") => {
      const token = keyringOverrideToken(window, claimProfile);
      const input = window.jwtKeyringInput;
      if (
        !token ||
        !input ||
        !record(input.payload) ||
        Object.hasOwn(input.payload, "exp") ||
        Object.hasOwn(input.payload, "iat")
      ) {
        return undefined;
      }
      const override = input.overrideOptions;
      const duration =
        override === undefined
          ? 10800
          : record(override) && record(override.jwt)
            ? override.jwt.expirationTime === "2h"
              ? 7200
              : !Object.hasOwn(override.jwt, "expirationTime")
                ? 900
                : undefined
            : undefined;
      if (duration === undefined) return undefined;
      for (const publication of tracePairs) {
        const response = publication[side];
        if (
          publication.path !== `/__test/profiles/${claimProfile}/api/auth/jwks` ||
          response.method !== "GET" ||
          response.responseStatus !== 200 ||
          !record(response.responseBody) ||
          !Array.isArray(response.responseBody.keys)
        ) {
          continue;
        }
        for (const key of response.responseBody.keys) {
          if (!record(key) || key.kty !== "OKP" || key.crv !== "Ed25519") continue;
          const payload = verifyKeyringToken(token, key, "EdDSA");
          if (
            !payload ||
            Object.hasOwn(payload, "iat") ||
            typeof payload.exp !== "number" ||
            !Number.isInteger(payload.exp) ||
            payload.exp - duration < Math.floor(window.startedAt / 1000) ||
            payload.exp - duration > Math.floor(window.finishedAt / 1000) ||
            !Object.entries(input.payload).every(
              ([name, value]) => stableJSON(payload[name]) === stableJSON(value),
            )
          ) {
            continue;
          }
          return stableJSON(payload);
        }
      }
    };
    const left = claims(signing.left, "a");
    const right = claims(signing.right, "b");
    if (left !== undefined && right !== undefined) keyringClaimReceipts.push({ left, right });
  }

  // Bind generated key dates to adapter receipts, a public key and a signature.
  for (const keyringProfile of [
    "jwt-keyring-plain",
    "jwt-keyring-standard",
    "jwt-keyring-empty-subject",
    "jwt-keyring-null-subject",
    claimProfile,
  ]) {
    const keyringPath = `/__test/profiles/${keyringProfile}/api/auth`;
    const plain = keyringProfile === "jwt-keyring-plain";
    const algorithm = plain ? "RS256" : "EdDSA";
    const keyringReceipts: { left: Record<string, unknown>; right: Record<string, unknown> }[] = [];
    const keyringBodies: { left: Record<string, unknown>; right: Record<string, unknown> }[] = [];
    const sameKeyringValue = (a: unknown, b: unknown): boolean => {
      if (a === b) {
        return true;
      }
      if (Array.isArray(a) && Array.isArray(b)) {
        return (
          a.length === b.length && a.every((child, index) => sameKeyringValue(child, b[index]))
        );
      }
      return (
        record(a) &&
        record(b) &&
        Object.keys(a).length === Object.keys(b).length &&
        Object.entries(a).every(
          ([field, value]) => Object.hasOwn(b, field) && sameKeyringValue(value, b[field]),
        )
      );
    };
    for (const observer of tracePairs) {
      if (
        observer.path !== "/__test/jwt-keyring" ||
        observer.a.method !== "POST" ||
        observer.a.responseStatus !== 200 ||
        observer.b.responseStatus !== 200 ||
        observer.left.jwtKeyringInput?.profile !== keyringProfile ||
        observer.right.jwtKeyringInput?.profile !== keyringProfile ||
        !["state", "legacy"].includes(observer.left.jwtKeyringInput.operation) ||
        observer.left.jwtKeyringInput.operation !== observer.right.jwtKeyringInput.operation
      ) {
        continue;
      }
      const a = controlBody(observer.left, "jwt-keyring");
      const b = controlBody(observer.right, "jwt-keyring");
      if (
        a &&
        b &&
        Array.isArray(a.keys) &&
        Array.isArray(b.keys) &&
        Array.isArray(a.events) &&
        Array.isArray(b.events)
      ) {
        keyringBodies.push({ left: a, right: b });
      }
    }
    function keyringSignature(
      row: Record<string, unknown>,
      side: "a" | "b",
      baseURL: string | undefined,
    ) {
      if (!record(row.publicKey) || !baseURL) {
        return false;
      }
      const publicKey = row.publicKey;
      return tracePairs.some((trace) => {
        const response = trace[side];
        if (
          trace.path !== `${keyringPath}/token` ||
          response.method !== "GET" ||
          response.responseStatus !== 200 ||
          !record(response.responseBody) ||
          typeof response.responseBody.token !== "string"
        ) {
          return false;
        }
        try {
          const [header, payload, signature] = response.responseBody.token.split(".");
          if (!header || !payload || !signature) {
            return false;
          }
          const h = JSON.parse(Buffer.from(header, "base64url").toString());
          const p = JSON.parse(Buffer.from(payload, "base64url").toString());
          return (
            h.alg === algorithm &&
            h.kid === row.id &&
            p.iss === baseURL &&
            p.aud === baseURL &&
            verify(
              plain ? "RSA-SHA256" : null,
              Buffer.from(`${header}.${payload}`),
              createPublicKey({ key: publicKey, format: "jwk" }),
              Buffer.from(signature, "base64url"),
            )
          );
        } catch {
          return false;
        }
      });
    }
    // A rejected create hook has no persisted key or signed publication. Its
    // immutable application receipt instead binds the generated key to the
    // failed public request, with an empty physical keyring after rejection.
    for (const observer of tracePairs) {
      if (
        observer.path !== "/__test/jwt-keyring" ||
        observer.a.method !== "POST" ||
        observer.a.responseStatus !== 200 ||
        observer.b.responseStatus !== 200 ||
        observer.left.jwtKeyringInput?.profile !== keyringProfile ||
        observer.right.jwtKeyringInput?.profile !== keyringProfile ||
        observer.left.jwtKeyringInput.operation !== "state" ||
        observer.right.jwtKeyringInput.operation !== "state"
      ) {
        continue;
      }
      const a = controlBody(observer.left, "jwt-keyring");
      const b = controlBody(observer.right, "jwt-keyring");
      if (
        !a ||
        !b ||
        !Array.isArray(a.keys) ||
        !Array.isArray(b.keys) ||
        a.keys.length ||
        b.keys.length ||
        !Array.isArray(a.events) ||
        !Array.isArray(b.events)
      ) {
        continue;
      }
      a.events.forEach((event, index) => {
        const other = (b.events as unknown[])[index];
        if (
          !record(event) ||
          !record(other) ||
          ![event, other].every(
            (entry) =>
              entry.operation === "create" &&
              entry.profile === keyringProfile &&
              record(entry.context) &&
              entry.context.path === "/jwks" &&
              entry.context.method === "GET" &&
              entry.context.marker === "application-marker" &&
              record(entry.key) &&
              entry.key.alg === algorithm &&
              entry.key.privateKeyEncrypted === !plain &&
              record(entry.key.publicKey),
          )
        ) {
          return;
        }
        const left = event.key as Record<string, unknown>;
        const right = other.key as Record<string, unknown>;
        if (!isDate(left.createdAt) || !isDate(right.createdAt)) return;
        try {
          for (const row of [left, right]) {
            const key = row.publicKey as Record<string, unknown>;
            if (plain ? key.kty !== "RSA" : key.kty !== "OKP" || key.crv !== "Ed25519") return;
            createPublicKey({ key: key as JsonWebKey, format: "jwk" });
          }
        } catch {
          return;
        }
        const producer = tracePairs.findLast(
          (candidate) =>
            candidate.path === `${keyringPath}/jwks` &&
            candidate.a.method === "GET" &&
            candidate.a.responseStatus === candidate.b.responseStatus &&
            [403, 500].includes(candidate.a.responseStatus as number) &&
            candidate.left.finishedAt <= observer.left.startedAt &&
            candidate.right.finishedAt <= observer.right.startedAt &&
            inWindows(
              Date.parse(left.createdAt as string),
              Date.parse(right.createdAt as string),
              candidate.left,
              candidate.right,
            ) &&
            (plain
              ? isDate(left.expiresAt) &&
                isDate(right.expiresAt) &&
                inWindows(
                  Date.parse(left.expiresAt) - 3600000,
                  Date.parse(right.expiresAt) - 3600000,
                  candidate.left,
                  candidate.right,
                )
              : left.expiresAt === null && right.expiresAt === null),
        );
        if (producer) keyringReceipts.push({ left, right });
      });
    }

    for (const producer of tracePairs) {
      if (
        producer.path !== `${keyringPath}/jwks` ||
        producer.a.method !== "GET" ||
        producer.a.responseStatus !== 200 ||
        producer.b.responseStatus !== 200 ||
        !record(producer.a.responseBody) ||
        !record(producer.b.responseBody) ||
        !Array.isArray(producer.a.responseBody.keys) ||
        !Array.isArray(producer.b.responseBody.keys)
      ) {
        continue;
      }
      for (const body of keyringBodies) {
        (body.left.keys as unknown[]).forEach((a, index) => {
          const b = (body.right.keys as unknown[])[index];
          if (
            !record(a) ||
            !record(b) ||
            !record(a.publicKey) ||
            !record(b.publicKey) ||
            !isDate(a.createdAt) ||
            !isDate(b.createdAt) ||
            ![a, b].every((row) => {
              if (!plain) return row.expiresAt === null;
              if (!isDate(row.expiresAt)) return false;
              const lifetime = Date.parse(row.expiresAt) - Date.parse(row.createdAt as string);
              return lifetime >= 3600000 && lifetime <= 3600005;
            })
          ) {
            return;
          }
          const published = (response: Record<string, unknown>, row: Record<string, unknown>) =>
            (response.keys as unknown[]).find(
              (key) =>
                record(key) &&
                key.kid === row.id &&
                key.alg === algorithm &&
                record(row.publicKey) &&
                (plain
                  ? key.kty === "RSA" && key.n === row.publicKey.n && key.e === row.publicKey.e
                  : key.kty === "OKP" && key.crv === "Ed25519" && key.x === row.publicKey.x) &&
                key.d === undefined,
            );
          const created = (
            state: Record<string, unknown>,
            row: Record<string, unknown>,
            serverOnly: boolean,
          ) =>
            (state.events as unknown[]).some(
              (event) =>
                record(event) &&
                event.operation === "create" &&
                event.profile === keyringProfile &&
                record(event.context) &&
                (serverOnly
                  ? event.context.path === "virtual:" &&
                    event.context.method === null &&
                    event.context.marker === null
                  : event.context.path === "/jwks" && event.context.method === "GET") &&
                record(event.key) &&
                event.key.alg === algorithm &&
                event.key.createdAt === row.createdAt &&
                event.key.expiresAt === row.expiresAt &&
                sameKeyringValue(event.key.publicKey, row.publicKey),
            );
          const leftKey = published(producer.a.responseBody as Record<string, unknown>, a);
          const rightKey = published(producer.b.responseBody as Record<string, unknown>, b);
          if (!record(leftKey) || !record(rightKey)) return;
          const fromJwks =
            inWindows(
              Date.parse(a.createdAt),
              Date.parse(b.createdAt),
              producer.left,
              producer.right,
            ) &&
            created(body.left, a, false) &&
            created(body.right, b, false) &&
            keyringSignature(a, "a", context.leftBaseURL) &&
            keyringSignature(b, "b", context.rightBaseURL);
          const closedSigning =
            (plain || keyringProfile === claimProfile) &&
            created(body.left, a, true) &&
            created(body.right, b, true) &&
            tracePairs.some((signing) => {
              if (
                signing.path !== "/__test/jwt-keyring" ||
                signing.a.method !== "POST" ||
                signing.a.responseStatus !== 200 ||
                signing.b.responseStatus !== 200 ||
                !inWindows(
                  Date.parse(a.createdAt as string),
                  Date.parse(b.createdAt as string),
                  signing.left,
                  signing.right,
                )
              ) {
                return false;
              }
              const leftToken = keyringOverrideToken(signing.left, keyringProfile);
              const rightToken = keyringOverrideToken(signing.right, keyringProfile);
              return (
                !!leftToken &&
                !!rightToken &&
                !!verifyKeyringToken(leftToken, leftKey, algorithm) &&
                !!verifyKeyringToken(rightToken, rightKey, algorithm)
              );
            });
          if (fromJwks || closedSigning) {
            keyringReceipts.push({ left: a, right: b });
          }
        });
      }
    }
    function collectKeyringCopies(a: unknown, b: unknown) {
      if (Array.isArray(a) && Array.isArray(b)) {
        a.forEach((child, index) => collectKeyringCopies(child, b[index]));
      } else if (record(a) && record(b)) {
        if (
          record(a.publicKey) &&
          record(b.publicKey) &&
          isDate(a.createdAt) &&
          isDate(b.createdAt)
        ) {
          const receipt = keyringReceipts.find(
            (item) =>
              sameKeyringValue(item.left.publicKey, a.publicKey) &&
              sameKeyringValue(item.right.publicKey, b.publicKey),
          );
          if (receipt) {
            const observed = keyringBodies.some((body) => {
              const copies = (state: Record<string, unknown>) => [
                ...(state.keys as unknown[]),
                ...(state.events as unknown[]).flatMap((event) =>
                  record(event) && event.operation === "create" ? [event.key] : [],
                ),
              ];
              return (
                copies(body.left).some((copy) => sameKeyringValue(copy, a)) &&
                copies(body.right).some((copy) => sameKeyringValue(copy, b))
              );
            });
            for (const field of ["createdAt", "expiresAt"] as const) {
              if (!isDate(a[field]) || !isDate(b[field])) {
                continue;
              }
              if (
                observed &&
                a[field] === receipt.left[field] &&
                b[field] === receipt.right[field]
              ) {
                approveDate([physicalOwner(a, b)], field, a[field], b[field]);
              } else {
                invalidPhysicalDates.add(dateKey(physicalOwner(a, b), field, a[field], b[field]));
              }
            }
          }
        }
        for (const [field, child] of Object.entries(a)) {
          if (
            ![
              "requestBodyShape",
              "responseBodyShape",
              "metadata",
              "custom",
              "additionalFields",
              "applicationData",
            ].includes(field)
          ) {
            collectKeyringCopies(child, b[field]);
          }
        }
      }
    }
    collectKeyringCopies(normalizedLeft, normalizedRight);
  }

  for (const [index, observer] of tracePairs.entries()) {
    if (
      observer.a.method !== "GET" ||
      observer.a.responseStatus !== 200 ||
      observer.b.responseStatus !== 200
    ) {
      continue;
    }

    const previous = tracePairs.slice(0, index).reverse();

    if (observer.path === "/__test/organization-member-addition/state") {
      const a = controlBody(observer.left, "member-addition");
      const b = controlBody(observer.right, "member-addition");

      if (
        !a ||
        !b ||
        !Array.isArray(a.receipts) ||
        !Array.isArray(b.receipts) ||
        !record(a.snapshot) ||
        !record(b.snapshot) ||
        !Array.isArray(a.snapshot.members) ||
        !Array.isArray(b.snapshot.members)
      ) {
        continue;
      }

      const leftMembers = a.snapshot.members;
      const rightMembers = b.snapshot.members;
      a.receipts.forEach((receipt, receiptIndex) => {
        const other = (b.receipts as unknown[])[receiptIndex];

        if (
          !record(receipt) ||
          !record(other) ||
          receipt.phase !== "after-add" ||
          other.phase !== "after-add" ||
          !record(receipt.member) ||
          !record(other.member)
        ) {
          return;
        }

        const am = receipt.member;
        const bm = other.member;
        const backed = (
          member: Record<string, unknown>,
          rows: unknown[],
          note: Record<string, unknown>,
        ) =>
          typeof member.id === "string" &&
          record(note.user) &&
          note.user.id === member.userId &&
          record(note.organization) &&
          note.organization.id === member.organizationId &&
          rows.some(
            (row) =>
              record(row) &&
              ["id", "organizationId", "userId", "role"].every(
                (field) => row[field] === member[field],
              ),
          );

        if (!backed(am, leftMembers, receipt) || !backed(bm, rightMembers, other)) {
          return;
        }

        const producer = previous.find(
          (pair) =>
            pair.path === "/__test/organization-member-addition/server" &&
            pair.a.method === "POST" &&
            pair.left.memberAdditionOwner?.organizationId === am.organizationId &&
            pair.right.memberAdditionOwner?.organizationId === bm.organizationId &&
            pair.left.memberAdditionOwner?.userId === am.userId &&
            pair.right.memberAdditionOwner?.userId === bm.userId,
        );

        if (
          producer &&
          isDate(am.createdAt) &&
          isDate(bm.createdAt) &&
          inWindows(
            Date.parse(am.createdAt),
            Date.parse(bm.createdAt),
            producer.left,
            producer.right,
          )
        ) {
          approveDate(dateOwners(am, bm), "createdAt", am.createdAt, bm.createdAt);
        }
      });
    }

    if (
      ["/__test/user-validation/state", "/__test/social-provider/state"].includes(observer.path) &&
      context.sessionCookieSecret
    ) {
      const kind = observer.path.includes("user-validation")
        ? "user-validation"
        : "social-provider";
      const a = controlBody(observer.left, kind);
      const b = controlBody(observer.right, kind);

      if (
        !a ||
        !b ||
        !Array.isArray(a.accounts) ||
        !Array.isArray(b.accounts) ||
        !Array.isArray(a.users) ||
        !Array.isArray(b.users)
      ) {
        continue;
      }

      const leftUsers = a.users;
      const rightUsers = b.users;

      for (const producer of previous) {
        const callback =
          /^(\/(?:api\/auth|__test\/profiles\/[^/]+\/api\/auth))\/callback\/([^/]+)$/.exec(
            producer.path,
          );

        if (
          !callback ||
          producer.a.method !== "GET" ||
          producer.a.responseStatus !== 302 ||
          producer.b.responseStatus !== 302
        ) {
          continue;
        }

        const token = (window: RequestWindow) =>
          window.sessionCookie &&
          sessionCookieName.test(window.sessionCookie.slice(0, window.sessionCookie.indexOf("=")))
            ? signedCookie(window.sessionCookie.slice(window.sessionCookie.indexOf("=") + 1)).token
            : undefined;
        const at = token(producer.left);
        const bt = token(producer.right);
        const pair = JSON.stringify([at, bt]);
        const owner = issuances.get(pair);

        if (
          !at ||
          !bt ||
          !owner ||
          !signedCookieIssuances.has(pair) ||
          owner.authPath !== callback[1] ||
          owner.left.finishedAt > producer.left.startedAt ||
          owner.right.finishedAt > producer.right.startedAt ||
          !previous
            .slice(previous.indexOf(producer) + 1)
            .some((candidate) => candidate.left === owner.left && candidate.right === owner.right)
        ) {
          continue;
        }

        // Linking returns a redirect with no new session. Its authenticated
        // request owns only account rows newly observed after this callback.
        const before = previous
          .slice(previous.indexOf(producer) + 1)
          .find(
            (candidate) =>
              candidate.path === observer.path &&
              candidate.a.method === "GET" &&
              candidate.a.responseStatus === 200 &&
              candidate.b.responseStatus === 200 &&
              candidate.left.finishedAt <= producer.left.startedAt &&
              candidate.right.finishedAt <= producer.right.startedAt,
          );
        const priorLeft = before && controlBody(before.left, kind);
        const priorRight = before && controlBody(before.right, kind);

        if (
          !priorLeft ||
          !priorRight ||
          !Array.isArray(priorLeft.accounts) ||
          !Array.isArray(priorRight.accounts)
        ) {
          continue;
        }

        const leftAccounts = priorLeft.accounts;
        const rightAccounts = priorRight.accounts;
        a.accounts.forEach((account, accountIndex) => {
          const other = (b.accounts as unknown[])[accountIndex];

          if (
            !record(account) ||
            !record(other) ||
            typeof account.id !== "string" ||
            typeof other.id !== "string" ||
            account.providerId !== callback[2] ||
            other.providerId !== callback[2] ||
            account.userId !== owner.leftUser ||
            other.userId !== owner.rightUser ||
            !isDate(account.createdAt) ||
            !isDate(other.createdAt) ||
            !inWindows(
              Date.parse(account.createdAt),
              Date.parse(other.createdAt),
              producer.left,
              producer.right,
            ) ||
            !leftUsers.some((user: unknown) => record(user) && user.id === account.userId) ||
            !rightUsers.some((user: unknown) => record(user) && user.id === other.userId) ||
            leftAccounts.some((row) => record(row) && row.id === account.id) ||
            rightAccounts.some((row) => record(row) && row.id === other.id)
          ) {
            return;
          }

          collectResponseDates(account, other, producer.left, producer.right);
          collectFixtureTokenDate(account, other, producer.left, producer.right);
        });
      }
    }

    if (
      ["/__test/social-provider/state", "/__test/managed-secrets/state"].includes(observer.path) &&
      context.sessionCookieSecret
    ) {
      const managed = observer.path === "/__test/managed-secrets/state";
      const a = controlBody(observer.left, managed ? "managed-secrets" : "social-provider");
      const b = controlBody(observer.right, managed ? "managed-secrets" : "social-provider");

      if (
        !a ||
        !b ||
        !Array.isArray(a.sessions) ||
        !Array.isArray(b.sessions) ||
        !Array.isArray(a.users) ||
        !Array.isArray(b.users) ||
        !Array.isArray(a.accounts) ||
        !Array.isArray(b.accounts)
      ) {
        continue;
      }

      for (const producer of previous) {
        const discord =
          !managed &&
          producer.path === "/__test/profiles/social-discord-default/api/auth/callback/discord";
        // The local GitLab fixture issues a one-hour provider token and the
        // default seven-day session. Its actual signed redirect owns these rows.
        if (
          (!discord &&
            !(
              managed
                ? /^\/__test\/profiles\/managed-(?:old|retained|retired|legacy|bare)\/api\/auth\/callback\/github$/
                : /^\/__test\/profiles\/social-gitlab-(?:issuer|issuer-slashes)\/api\/auth\/callback\/gitlab$/
            ).test(producer.path)) ||
          producer.a.method !== "GET" ||
          producer.a.responseStatus !== 302 ||
          producer.b.responseStatus !== 302
        ) {
          continue;
        }

        const authPath = producer.path.slice(0, producer.path.lastIndexOf("/callback/"));
        const expected =
          context.sessionCookieSecretsByAuthPath?.[authPath] ?? context.sessionCookieSecret;
        const token = (window: RequestWindow) => {
          const cookie = window.issuedSessionCookie;
          return cookie && sessionCookieName.test(cookie.slice(0, cookie.indexOf("=")))
            ? signedCookie(cookie.slice(cookie.indexOf("=") + 1), expected).token
            : undefined;
        };
        const at = token(producer.left);
        const bt = token(producer.right);

        if (!at || !bt) {
          continue;
        }

        const session = (body: Record<string, unknown>, token: string) =>
          (body.sessions as unknown[]).find((row) => record(row) && row.token === token);
        const am = session(a, at);
        const bm = session(b, bt);

        if (
          !record(am) ||
          !record(bm) ||
          typeof am.userId !== "string" ||
          typeof bm.userId !== "string"
        ) {
          continue;
        }

        const user = (body: Record<string, unknown>, id: string) =>
          (body.users as unknown[]).find((row) => record(row) && row.id === id);
        const account = (body: Record<string, unknown>, id: string) =>
          (body.accounts as unknown[]).find(
            (row) =>
              record(row) &&
              row.userId === id &&
              row.providerId === (managed ? "github" : discord ? "discord" : "gitlab"),
          );
        const au = user(a, am.userId);
        const bu = user(b, bm.userId);
        const aa = account(a, am.userId);
        const ba = account(b, bm.userId);

        if (!record(au) || !record(bu) || !record(aa) || !record(ba)) {
          continue;
        }

        if (discord) {
          const prior = previous.slice(previous.indexOf(producer) + 1);
          const configured = prior.find(
            (pair) =>
              pair.path === "/__test/social-provider/profile" &&
              pair.a.method === "POST" &&
              pair.a.responseStatus === 200 &&
              pair.b.responseStatus === 200 &&
              pair.left.finishedAt <= producer.left.startedAt &&
              pair.right.finishedAt <= producer.right.startedAt,
          );
          const ap = configured?.left.verificationInput;
          const bp = configured?.right.verificationInput;
          const before = prior.find(
            (pair) =>
              pair.path === observer.path &&
              pair.a.method === "GET" &&
              pair.a.responseStatus === 200 &&
              pair.b.responseStatus === 200 &&
              pair.left.finishedAt <= producer.left.startedAt &&
              pair.right.finishedAt <= producer.right.startedAt,
          );
          const priorLeft = before && controlBody(before.left, "social-provider");
          const priorRight = before && controlBody(before.right, "social-provider");
          const read = previous
            .slice(0, previous.indexOf(producer))
            .find(
              (pair) =>
                pair.path === `${authPath}/get-session` &&
                pair.a.method === "GET" &&
                pair.a.responseStatus === 200 &&
                pair.b.responseStatus === 200 &&
                pair.left.startedAt >= producer.left.finishedAt &&
                pair.right.startedAt >= producer.right.finishedAt,
            );
          const publicOwner = (
            body: unknown,
            window: RequestWindow | undefined,
            session: Record<string, unknown>,
            user: Record<string, unknown>,
          ) => {
            if (!record(body) || !record(body.session) || !record(body.user)) return false;
            const observed = body.session;
            return (
              ["id", "token", "userId"].every((field) => observed[field] === session[field]) &&
              body.user.id === user.id &&
              body.user.email === user.email &&
              issuedCookie(window?.sessionCookie, session.token as string, authPath)
            );
          };
          const newRows = (before: Record<string, unknown> | undefined, rows: unknown[]) =>
            before &&
            ["users", "accounts", "sessions"].every(
              (key, index) =>
                Array.isArray(before[key]) &&
                record(rows[index]) &&
                !(before[key] as unknown[]).some(
                  (row) => record(row) && row.id === (rows[index] as Record<string, unknown>).id,
                ),
            );
          const providerReceipts = (
            body: Record<string, unknown>,
            before: Record<string, unknown> | undefined,
            trace: Record<string, unknown>,
            baseURL: string,
          ) => {
            if (!Array.isArray(body.receipts) || !Array.isArray(before?.receipts)) return false;
            const receipts = body.receipts.slice(before.receipts.length);
            const token = receipts[0];
            const info = receipts[1];
            return (
              receipts.length === 2 &&
              record(token) &&
              token.path === "/token" &&
              token.method === "POST" &&
              record(token.body) &&
              token.body.grant_type === "authorization_code" &&
              token.body.code === new URL(trace.path as string, baseURL).searchParams.get("code") &&
              token.body.redirect_uri === `${baseURL}${authPath}/callback/discord` &&
              record(info) &&
              info.path === "/userinfo" &&
              info.method === "GET" &&
              info.authorization === "Bearer fixture-discord-access"
            );
          };
          if (
            !record(ap) ||
            !record(bp) ||
            !samePublication(ap, bp) ||
            typeof ap.id !== "string" ||
            !ap.id ||
            aa.accountId !== ap.id ||
            ba.accountId !== bp.id ||
            au.email !== ap.email ||
            bu.email !== bp.email ||
            aa.accessToken !== "fixture-discord-access" ||
            ba.accessToken !== "fixture-discord-access" ||
            !newRows(priorLeft, [au, aa, am]) ||
            !newRows(priorRight, [bu, ba, bm]) ||
            !publicOwner(read?.a.responseBody, read?.left, am, au) ||
            !publicOwner(read?.b.responseBody, read?.right, bm, bu) ||
            !providerReceipts(a, priorLeft, producer.a, context.leftBaseURL) ||
            !providerReceipts(b, priorRight, producer.b, context.rightBaseURL)
          ) {
            continue;
          }
        }

        if (
          (managed || discord) &&
          issuedCookie(producer.left.issuedSessionCookie, at, authPath) &&
          issuedCookie(producer.right.issuedSessionCookie, bt, authPath)
        ) {
          const receipt = {
            left: producer.left,
            right: producer.right,
            leftUser: am.userId,
            rightUser: bm.userId,
            authPath,
          };
          issuances.set(JSON.stringify([at, bt]), receipt);
          signedCookieIssuances.add(JSON.stringify([at, bt]));
          cookieOwners.set(
            JSON.stringify([producer.left.issuedSessionCookie, producer.right.issuedSessionCookie]),
            receipt,
          );
          identity(at, bt, `traces.${index}.responseCookies`, "token");
        }

        collectResponseDates(
          { session: am, user: au, account: aa },
          { session: bm, user: bu, account: ba },
          producer.left,
          producer.right,
        );
        collectFixtureTokenDate(
          aa,
          ba,
          producer.left,
          producer.right,
          discord ? "discord" : "gitlab",
        );

        for (const [left, right, field, lifetime] of [[am, bm, "expiresAt", 604800000]] as const) {
          if (
            isDate(left[field]) &&
            isDate(right[field]) &&
            inWindows(
              Date.parse(left[field]) - lifetime,
              Date.parse(right[field]) - lifetime,
              producer.left,
              producer.right,
            )
          ) {
            approveDate(dateOwners(left, right), field, left[field], right[field]);
          }
        }
      }
    }
  }

  // API-key middleware constructs a new virtual session on every request. Bind
  // signed snapshot dates to the signing request, actual key issuance and a
  // separately returned virtual session with the same owner and lifetime.
  for (const producer of tracePairs) {
    if (
      producer.a.method !== "GET" ||
      !producer.path.endsWith("/api/auth/token") ||
      producer.a.responseStatus !== 200 ||
      producer.b.responseStatus !== 200
    ) {
      continue;
    }

    const a =
      record(producer.a.responseBody) && typeof producer.a.responseBody.token === "string"
        ? jwt(producer.a.responseBody.token)?.payload
        : undefined;
    const b =
      record(producer.b.responseBody) && typeof producer.b.responseBody.token === "string"
        ? jwt(producer.b.responseBody.token)?.payload
        : undefined;

    if (
      !a ||
      !b ||
      !record(a.snapshot) ||
      !record(b.snapshot) ||
      !record(a.snapshot.session) ||
      !record(b.snapshot.session)
    ) {
      continue;
    }

    const leftSession = a.snapshot.session;
    const rightSession = b.snapshot.session;
    const base = producer.path.slice(0, -6);
    const sameOwner = (row: Record<string, unknown>, session: Record<string, unknown>) =>
      row.id === session.id && row.token === session.token && row.userId === session.userId;
    const issued = tracePairs.some(
      (pair) =>
        pair.path === `${base}/api-key/create` &&
        pair.a.method === "POST" &&
        pair.a.responseStatus === 200 &&
        pair.b.responseStatus === 200 &&
        record(pair.a.responseBody) &&
        record(pair.b.responseBody) &&
        [pair.a.responseBody, pair.b.responseBody].every((key, index) => {
          const session = index === 0 ? leftSession : rightSession;
          return (
            typeof key.id === "string" &&
            typeof key.key === "string" &&
            typeof key.referenceId === "string" &&
            key.id === session.id &&
            key.key === session.token &&
            key.referenceId === session.userId &&
            key.expiresAt === null
          );
        }),
    );

    if (!issued) {
      continue;
    }

    const independent = tracePairs.find(
      (pair) =>
        pair.path === `${base}/get-session` &&
        pair.a.method === "GET" &&
        pair.a.responseStatus === 200 &&
        pair.b.responseStatus === 200 &&
        record(pair.a.responseBody) &&
        record(pair.b.responseBody) &&
        record(pair.a.responseBody.session) &&
        record(pair.b.responseBody.session) &&
        sameOwner(pair.a.responseBody.session, leftSession) &&
        sameOwner(pair.b.responseBody.session, rightSession),
    );

    if (!independent) {
      continue;
    }

    const leftObserved = (independent.a.responseBody as { session: Record<string, unknown> })
      .session;
    const rightObserved = (independent.b.responseBody as { session: Record<string, unknown> })
      .session;

    if (
      ![leftObserved, rightObserved, leftSession, rightSession].every((row) =>
        ["createdAt", "updatedAt", "expiresAt"].every((field) => isDate(row[field])),
      )
    ) {
      continue;
    }

    const lifetime = (row: Record<string, unknown>) =>
      Date.parse(String(row.expiresAt)) - Date.parse(String(row.createdAt));

    if (
      Math.abs(lifetime(leftObserved) - lifetime(rightObserved)) > 5 ||
      !approvedDate(
        dateOwners(leftObserved, rightObserved),
        "createdAt",
        String(leftObserved.createdAt),
        String(rightObserved.createdAt),
      )
    ) {
      continue;
    }

    const valid =
      ["createdAt", "updatedAt"].every((field) =>
        inWindows(
          Date.parse(String(leftSession[field])),
          Date.parse(String(rightSession[field])),
          producer.left,
          producer.right,
        ),
      ) &&
      inWindows(
        Date.parse(String(leftSession.expiresAt)) - lifetime(leftObserved),
        Date.parse(String(rightSession.expiresAt)) - lifetime(rightObserved),
        producer.left,
        producer.right,
      );

    if (valid) {
      for (const field of ["createdAt", "updatedAt", "expiresAt"]) {
        approveDate(
          dateOwners(leftSession, rightSession),
          field,
          String(leftSession[field]),
          String(rightSession[field]),
        );
      }
    }
  }

  function observedPhysical(
    value: Record<string, unknown>,
    observations: readonly PhysicalObservation[] | undefined,
    kind: PhysicalObservation["kind"],
  ): boolean {
    const raw = { ...value };
    if (kind === "verification") {
      if (record(raw.identifier) && Object.keys(raw.identifier).join() === "token") {
        raw.identifier = raw.identifier.token;
      }
      if (record(raw.value) && Object.keys(raw.value).join() === "userId") {
        raw.value = raw.value.userId;
      }
    }
    return !!observations?.some((observation) => {
      if (
        observation.kind !== kind ||
        observation.digest !==
          createHash("sha256").update(JSON.stringify(observation.body)).digest("hex")
      ) {
        return false;
      }
      if (kind === "verification") {
        return (
          raw.identifier === observation.owner &&
          Array.isArray(observation.body) &&
          observation.body.some((row) => samePublication(raw, row))
        );
      }
      return (
        raw.userId === observation.owner &&
        record(observation.body) &&
        record(observation.body.user) &&
        observation.body.user.id === observation.owner &&
        Array.isArray(observation.body.sessions) &&
        observation.body.sessions.some((row) => samePublication(raw, row))
      );
    });
  }

  function physicalShape(a: Record<string, unknown>, b: Record<string, unknown>) {
    for (const field of ["createdAt", "updatedAt", "expiresAt"]) {
      const av = a[field];
      const bv = b[field];
      if (
        isDate(av) &&
        isDate(bv) &&
        (new Date(Date.parse(av)).toISOString() !== av ||
          new Date(Date.parse(bv)).toISOString() !== bv)
      ) {
        invalidPhysicalDates.add(dateKey(physicalOwner(a, b), field, av, bv));
      }
    }
  }

  // Physical observer rows need their producer's clock, not the scenario clock.
  // Only a verified issued cookie and its exact token/user pair may supply it.
  function physicalSessions(a: unknown, b: unknown) {
    if (Array.isArray(a) && Array.isArray(b)) {
      a.forEach((child, i) => physicalSessions(child, b[i]));
      return;
    }

    if (!record(a) || !record(b)) {
      return;
    }

    if (
      typeof a.id === "string" &&
      typeof b.id === "string" &&
      typeof a.token === "string" &&
      typeof b.token === "string" &&
      typeof a.userId === "string" &&
      typeof b.userId === "string" &&
      isDate(a.expiresAt) &&
      isDate(b.expiresAt)
    ) {
      const pair = JSON.stringify([a.token, b.token]);
      const receipt = issuances.get(pair);
      const observedLeft = observedPhysical(a, context.leftPhysicalObservations, "session");
      const observedRight = observedPhysical(b, context.rightPhysicalObservations, "session");

      if (
        receipt &&
        signedCookieIssuances.has(pair) &&
        (observedLeft || observedRight) &&
        !(
          observedLeft &&
          observedRight &&
          a.userId === receipt.leftUser &&
          b.userId === receipt.rightUser
        )
      ) {
        for (const field of ["createdAt", "updatedAt", "expiresAt"]) {
          if (isDate(a[field]) && isDate(b[field])) {
            invalidPhysicalDates.add(dateKey(physicalOwner(a, b), field, a[field], b[field]));
          }
        }
      }

      if (
        receipt &&
        signedCookieIssuances.has(pair) &&
        a.userId === receipt.leftUser &&
        b.userId === receipt.rightUser &&
        observedLeft &&
        observedRight
      ) {
        physicalShape(a, b);
        const owners = [physicalOwner(a, b)];

        for (const field of ["createdAt", "updatedAt"]) {
          const av = a[field];
          const bv = b[field];
          if (
            isDate(av) &&
            isDate(bv) &&
            inWindows(Date.parse(av), Date.parse(bv), receipt.left, receipt.right)
          ) {
            approveDate(owners, field, av, bv);
          }
        }

        // These profiles use the real default seven-day session policy. Their
        // narrow observer omits creation dates; subtract the configured lifetime
        // and require the independent issuance windows on both runtimes.
        if (
          !isDate(a.createdAt) &&
          !isDate(b.createdAt) &&
          (receipt.authPath === "/api/auth" ||
            receipt.authPath === "/__test/profiles/org-member-addition/api/auth" ||
            receipt.authPath === "/__test/profiles/dispatch-default/api/auth")
        ) {
          if (
            inWindows(
              Date.parse(a.expiresAt) - 604800000,
              Date.parse(b.expiresAt) - 604800000,
              receipt.left,
              receipt.right,
            )
          ) {
            approveDate(owners, "expiresAt", a.expiresAt, b.expiresAt);
          } else {
            for (const owner of owners) {
              invalidLifetimes.add(dateKey(owner, "expiresAt", a.expiresAt, b.expiresAt));
            }
          }
        } else if (
          isDate(a.createdAt) &&
          isDate(b.createdAt) &&
          approvedDate(owners, "createdAt", a.createdAt, b.createdAt)
        ) {
          if (
            Math.abs(
              Date.parse(a.expiresAt) -
                Date.parse(a.createdAt) -
                (Date.parse(b.expiresAt) - Date.parse(b.createdAt)),
            ) <= 5
          ) {
            approveDate(owners, "expiresAt", a.expiresAt, b.expiresAt);
          } else {
            for (const owner of owners) {
              invalidLifetimes.add(dateKey(owner, "expiresAt", a.expiresAt, b.expiresAt));
            }
          }
        }
      }
    }

    for (const [key, child] of Object.entries(a)) {
      if (
        ![
          "metadata",
          "custom",
          "additionalFields",
          "applicationData",
          "requestBodyShape",
          "responseBodyShape",
          "compactSessionCache",
          "traces",
        ].includes(key)
      ) {
        physicalSessions(child, b[key]);
      }
    }
  }

  physicalSessions(normalizedLeft, normalizedRight);

  // Physical challenge, counter and trust rows use authenticated issuance
  // receipts and the existing complete verification observer, never a read clock.
  const issuedVerificationRows = new Map<
    string,
    {
      a: Record<string, unknown>;
      b: Record<string, unknown>;
      receipt: ClockReceipt & { lifetime: number; trust?: boolean };
    }
  >();
  const verificationRows: { a: Record<string, unknown>; b: Record<string, unknown> }[] = [];

  function collectVerificationRows(a: unknown, b: unknown) {
    if (Array.isArray(a) && Array.isArray(b)) {
      a.forEach((child, i) => collectVerificationRows(child, b[i]));
      return;
    }

    if (!record(a) || !record(b)) {
      return;
    }

    if (
      typeof a.id === "string" &&
      typeof b.id === "string" &&
      record(a.identifier) &&
      record(b.identifier) &&
      typeof a.identifier.token === "string" &&
      typeof b.identifier.token === "string"
    ) {
      if (
        observedPhysical(a, context.leftPhysicalObservations, "verification") &&
        observedPhysical(b, context.rightPhysicalObservations, "verification")
      ) {
        verificationRows.push({ a, b });
      }
      const receipt = verificationIssuances.get(
        JSON.stringify([a.identifier.token, b.identifier.token]),
      );
      if (
        receipt &&
        observedPhysical(a, context.leftPhysicalObservations, "verification") &&
        observedPhysical(b, context.rightPhysicalObservations, "verification") &&
        record(a.value) &&
        record(b.value) &&
        a.value.userId === receipt.leftUser &&
        b.value.userId === receipt.rightUser
      ) {
        issuedVerificationRows.set(JSON.stringify([a.identifier.token, b.identifier.token]), {
          a,
          b,
          receipt,
        });
      }
    }

    for (const [key, child] of Object.entries(a)) {
      if (
        ![
          "metadata",
          "custom",
          "additionalFields",
          "applicationData",
          "requestBodyShape",
          "responseBodyShape",
        ].includes(key)
      ) {
        collectVerificationRows(child, b[key]);
      }
    }
  }

  collectVerificationRows(normalizedLeft, normalizedRight);

  for (const { a, b } of verificationRows) {
    const at = (a.identifier as { token: string }).token;
    const bt = (b.identifier as { token: string }).token;
    const attempt = at.startsWith("2fa-attempts-") && bt.startsWith("2fa-attempts-");
    const challenge = issuedVerificationRows.get(
      JSON.stringify(attempt ? [at.slice(13), bt.slice(13)] : [at, bt]),
    );

    if (
      !challenge ||
      (attempt
        ? challenge.receipt.trust ||
          a.value !== "0" ||
          b.value !== "0" ||
          a.expiresAt !== challenge.a.expiresAt ||
          b.expiresAt !== challenge.b.expiresAt
        : a !== challenge.a || b !== challenge.b)
    ) {
      continue;
    }

    physicalShape(a, b);
    const { receipt } = challenge;
    const owners = [physicalOwner(a, b)];
    const mutation = receipt.trust
      ? tracePairs.find(
          (pair) =>
            pair.path === "/__test/verification-state" &&
            pair.a.method === "POST" &&
            pair.a.responseStatus === 200 &&
            pair.b.responseStatus === 200 &&
            record(pair.left.verificationInput) &&
            record(pair.right.verificationInput) &&
            pair.left.verificationInput.action === "expire" &&
            pair.right.verificationInput.action === "expire" &&
            pair.left.verificationInput.identifier === at &&
            pair.right.verificationInput.identifier === bt &&
            pair.left.verificationInput.expiresAt === a.expiresAt &&
            pair.right.verificationInput.expiresAt === b.expiresAt,
        )
      : undefined;

    for (const field of ["createdAt", "updatedAt"]) {
      const av = a[field];
      const bv = b[field];
      const producer = field === "updatedAt" && mutation ? mutation : receipt;

      if (
        isDate(av) &&
        isDate(bv) &&
        inWindows(Date.parse(av), Date.parse(bv), producer.left, producer.right)
      ) {
        approveDate(owners, field, av, bv);
      }
    }

    if (isDate(a.expiresAt) && isDate(b.expiresAt)) {
      if (
        mutation ||
        inWindows(
          Date.parse(a.expiresAt) - receipt.lifetime,
          Date.parse(b.expiresAt) - receipt.lifetime,
          receipt.left,
          receipt.right,
        )
      ) {
        approveDate(owners, "expiresAt", a.expiresAt, b.expiresAt);
      } else {
        for (const owner of owners) {
          invalidLifetimes.add(dateKey(owner, "expiresAt", a.expiresAt, b.expiresAt));
        }
      }
    }
  }

  const verificationPublications = verificationPublicationPairs(
    normalizedLeft,
    normalizedRight,
    context.leftRequestWindows,
    context.rightRequestWindows,
    (a, b, leftCookie, rightCookie) => {
      if (!context.sessionCookieSecret || !signedCookieIssuances.has(JSON.stringify([a, b]))) {
        return false;
      }
      return (
        signedCookie(leftCookie.slice(leftCookie.indexOf("=") + 1)).token === a &&
        signedCookie(rightCookie.slice(rightCookie.indexOf("=") + 1)).token === b
      );
    },
    (state, cookie) =>
      !!context.sessionCookieSecret &&
      /^(?:__Secure-)?better-auth\.state=/.test(cookie) &&
      signedCookie(cookie.slice(cookie.indexOf("=") + 1)).token === state,
  );

  if (context.scimUserPatchClock) {
    const clock = (root: unknown, windows: ComparisonContext["leftRequestWindows"]) => {
      if (!record(root) || !Array.isArray(root.traces)) return;
      const [create, patch] = root.traces;
      const window = windows?.[1];
      const collection = "/__test/profiles/scim/api/auth/scim/v2/Users";
      if (
        root.traces.length !== 2 ||
        !record(create) ||
        !record(patch) ||
        !window ||
        create.actor !== patch.actor ||
        create.method !== "POST" ||
        create.path !== collection ||
        create.responseStatus !== 201 ||
        patch.method !== "PATCH" ||
        patch.responseStatus !== 200 ||
        !record(create.responseBody) ||
        !record(patch.responseBody) ||
        typeof create.responseBody.id !== "string" ||
        patch.path !== `${collection}/${encodeURIComponent(create.responseBody.id)}` ||
        patch.responseBody.id !== create.responseBody.id
      )
        return;
      const before = create.responseBody.meta;
      const after = patch.responseBody.meta;
      if (
        !record(before) ||
        !record(after) ||
        !isDate(before.created) ||
        before.created !== after.created ||
        !isDate(before.lastModified) ||
        !isDate(after.lastModified) ||
        Date.parse(before.created) > Date.parse(before.lastModified) ||
        Date.parse(before.lastModified) > Date.parse(after.lastModified) ||
        Date.parse(after.lastModified) < window.startedAt ||
        Date.parse(after.lastModified) > window.finishedAt
      )
        return;
      return { meta: after, modified: after.lastModified };
    };
    const left = clock(normalizedLeft, context.leftRequestWindows);
    const right = clock(normalizedRight, context.rightRequestWindows);
    if (!left || !right) {
      fail(
        "traces.1.responseBody.meta.lastModified",
        "SCIM item modification lacks its producing PATCH window",
      );
    } else {
      approveDate(dateOwners(left.meta, right.meta), "lastModified", left.modified, right.modified);
    }
  }

  // Default lifetime diagnostics retain exact copies of cache sets, snapshots and
  // backend hook events. Only their own admitted producer can explain a date.
  function approveVerificationSnapshot(
    left: Record<string, unknown>,
    right: Record<string, unknown>,
    pair: PublicationPair,
  ) {
    if (!context.verificationDefaultClock || !pair.valid) return;
    const valid = (row: Record<string, unknown>, receipt: Record<string, unknown>) => {
      if (!record(receipt.request) || !record(receipt.before) || !record(receipt.snapshot))
        return false;
      const { request, before, snapshot } = receipt;
      return (
        (samePublication(row, snapshot) || samePublication(row, before.snapshot)) &&
        ["createdAt", "updatedAt"].every((key) => {
          const value = row[key];
          return (
            value === undefined ||
            (isDate(value) &&
              Date.parse(value) >= Date.parse(String(request.startedAt)) &&
              Date.parse(value) <= Date.parse(String(request.finishedAt)))
          );
        }) &&
        row.expiresAt === snapshot.expiresAt
      );
    };
    const raw = (row: Record<string, unknown>) => {
      const value = row.value;
      if (!record(value)) return row;
      if (typeof value.token === "string") return { ...row, value: value.token };
      if (
        record(value.otp) &&
        typeof value.otp.token === "string" &&
        typeof value.counter === "string"
      ) {
        return { ...row, value: `${value.otp.token}:${value.counter}` };
      }
      return row;
    };
    if (!valid(raw(left), pair.left) || !valid(raw(right), pair.right)) return;
    approveClockFields(left, right, ["createdAt", "updatedAt", "expiresAt"]);
  }

  function approveClockFields(
    left: Record<string, unknown>,
    right: Record<string, unknown>,
    fields: readonly string[],
  ) {
    const owners = [physicalOwner(left, right)];
    for (const field of fields) {
      if (isDate(left[field]) && isDate(right[field])) {
        approveDate(owners, field, left[field], right[field]);
      }
    }
  }

  if (context.verificationDefaultClock) {
    const observation = (root: unknown) =>
      record(root) && record(root.observation) ? root.observation : undefined;
    const l = observation(normalizedLeft);
    const r = observation(normalizedRight);
    const validPairs = verificationPublications.filter(({ valid }) => valid);
    const walk = (a: unknown, b: unknown) => {
      if (Array.isArray(a) && Array.isArray(b)) {
        a.forEach((value, i) => walk(value, b[i]));
        return;
      }
      if (!record(a) || !record(b)) return;
      for (const pair of validPairs) {
        approveVerificationSnapshot(a, b, pair);
        const as = pair.left.set;
        const bs = pair.right.set;
        if (!record(as) || !record(bs)) continue;
        const cacheCopy = (row: Record<string, unknown>, set: Record<string, unknown>) => {
          const value = row.value;
          if (!record(value) || !record(set.value)) return false;
          const val = value.value;
          const rawValue = record(val)
            ? record(val.otp)
              ? `${val.otp.token}:${val.counter}`
              : val.token
            : val;
          return (
            row.key === set.key &&
            isDate(row.expiresAt) &&
            Date.parse(row.expiresAt) === Date.parse(String(set.storageExpiresAt)) &&
            samePublication({ ...value, value: rawValue }, set.value)
          );
        };
        if (cacheCopy(a, as) && cacheCopy(b, bs)) approveClockFields(a, b, ["expiresAt"]);

        const diagnostic = (
          row: Record<string, unknown>,
          receipt: Record<string, unknown>,
          set: Record<string, unknown>,
        ) => {
          if (
            !samePublication(row.publication, set) ||
            !record(row.computationInterval) ||
            !record(receipt.before) ||
            !record(receipt.snapshot)
          )
            return;
          const interval = row.computationInterval;
          if (
            row.expiresAt !== receipt.snapshot.expiresAt ||
            interval.finishedAt !== set.executedAt ||
            !isDate(interval.startedAt) ||
            Date.parse(interval.startedAt) < Date.parse(String(receipt.before.executedAt)) ||
            Date.parse(interval.startedAt) > Date.parse(String(set.executedAt))
          )
            return;
          return interval;
        };
        const ai = diagnostic(a, pair.left, as);
        const bi = diagnostic(b, pair.right, bs);
        if (ai && bi) {
          approveClockFields(a, b, ["expiresAt"]);
          approveClockFields(ai, bi, ["startedAt", "finishedAt"]);
        }
      }
      for (const [key, child] of Object.entries(a)) walk(child, b[key]);
    };
    walk(l?.after, r?.after);
    walk(l?.publications, r?.publications);

    const signup = (scope: Record<string, unknown> | undefined) =>
      record(scope?.signup) && record(scope.signup.data) ? scope.signup.data : undefined;
    const ls = signup(l);
    const rs = signup(r);
    const tokenPair = JSON.stringify([ls?.token, rs?.token]);
    const issuance = signedCookieIssuances.has(tokenPair) ? issuances.get(tokenPair) : undefined;
    if (
      issuance &&
      /\/verification-storage-(?:cache|mixed)-default\/api\/auth$/.test(issuance.authPath) &&
      record(l?.after) &&
      record(r?.after)
    ) {
      for (const table of ["accounts", "sessions"]) {
        const lhs = l.after[table];
        const rhs = r.after[table];
        if (!Array.isArray(lhs) || !Array.isArray(rhs)) continue;
        const matches = (row: unknown, user: string, token: unknown) =>
          record(row) &&
          row.userId === user &&
          (table === "sessions"
            ? row.token === token
            : row.providerId === "credential" && row.accountId === user);
        if (
          lhs.filter((row) => matches(row, issuance.leftUser, ls?.token)).length !== 1 ||
          rhs.filter((row) => matches(row, issuance.rightUser, rs?.token)).length !== 1
        )
          continue;
        lhs.forEach((a, i) => {
          const b = rhs[i];
          if (
            !matches(a, issuance.leftUser, ls?.token) ||
            !matches(b, issuance.rightUser, rs?.token)
          )
            return;
          if (
            !["createdAt", "updatedAt"].every(
              (field) =>
                isDate(a[field]) &&
                isDate(b[field]) &&
                inWindows(
                  Date.parse(a[field]),
                  Date.parse(b[field]),
                  issuance.left,
                  issuance.right,
                ),
            )
          )
            return;
          approveClockFields(a, b, ["createdAt", "updatedAt"]);
          if (
            table === "sessions" &&
            [a, b].every(
              (row) => Date.parse(row.expiresAt) - Date.parse(row.createdAt) === 7 * 86400 * 1000,
            )
          ) {
            approveClockFields(a, b, ["expiresAt"]);
          }
        });
      }
    }
  }

  function traceEndpoint(root: unknown, path: string): string | undefined {
    const index = /^traces\.(\d+)\.responseBody(?:\.|$)/.exec(path)?.[1];

    if (index === undefined || !record(root) || !Array.isArray(root.traces)) {
      return;
    }

    const trace = root.traces[Number(index)];
    return record(trace) && typeof trace.path === "string" ? trace.path.split("?")[0] : undefined;
  }

  function ssoMemoryRedirect(root: unknown, path: string, value: string, base: string): boolean {
    const index = /^traces\.(\d+)\.responseBody\.redirectURI$/.exec(path)?.[1];
    const mount = "/__test/profiles/sso-memory/api/auth";
    if (index === undefined || !record(root) || !Array.isArray(root.traces)) return false;
    const entry = root.traces[Number(index)];
    return (
      record(entry) &&
      entry.method === "POST" &&
      entry.path === `${mount}/sso/register` &&
      entry.responseStatus === 200 &&
      record(entry.responseBody) &&
      typeof entry.responseBody.providerId === "string" &&
      value === new URL(`${mount}/sso/callback/${entry.responseBody.providerId}`, base).href
    );
  }

  function clientIssuanceClock(
    root: unknown,
    path: string,
    value: number,
    windows: ComparisonContext["leftRequestWindows"],
    startedAt: number,
    finishedAt: number,
  ): boolean {
    const location = /^traces\.(\d+)\.responseBody(?:\.(\d+))?\.client_id_issued_at$/.exec(path);
    const position = location ? Number(location[1]) : undefined;
    const currentWindow = position === undefined ? undefined : windows?.[position];
    const inWindow = (seconds: number, window: Pick<RequestWindow, "startedAt" | "finishedAt">) =>
      Number.isInteger(seconds) &&
      seconds >= Math.floor(window.startedAt / 1000) &&
      seconds <= Math.floor(window.finishedAt / 1000);

    const issuer = /^(.*\/oauth2)\//.exec(traceEndpoint(root, path) ?? "")?.[1];
    if (issuer && position !== undefined && windows && record(root) && Array.isArray(root.traces)) {
      const current = root.traces[position];
      const body = current?.responseBody;
      const index = location?.[2];
      const client = index === undefined ? body : body?.[Number(index)];
      if (
        current?.responseStatus === 201 ||
        !record(client) ||
        typeof client.client_id !== "string"
      ) {
        return inWindow(value, currentWindow ?? { startedAt, finishedAt });
      }
      const creation = root.traces.slice(0, position).findLastIndex((trace) => {
        if (
          !record(trace) ||
          trace.method !== "POST" ||
          trace.responseStatus !== 201 ||
          typeof trace.path !== "string" ||
          !record(trace.responseBody)
        )
          return false;
        const endpoint = trace.path.split("?")[0];
        return (
          (endpoint === `${issuer}/register` ||
            endpoint === `${issuer}/create-client` ||
            endpoint === `${issuer}/admin/create-client`) &&
          trace.responseBody.client_id === client.client_id
        );
      });
      const issued = root.traces[creation]?.responseBody?.client_id_issued_at;
      const receipt = windows[creation];
      if (creation >= 0) {
        return receipt !== undefined && value === issued && inWindow(value, receipt);
      }
    }
    return inWindow(value, currentWindow ?? { startedAt, finishedAt });
  }

  function compareOAuthTokenExpiry(path: string, a: unknown, b: unknown): boolean {
    const index = /^traces\.(\d+)\.responseBody\.expires_at$/.exec(path)?.[1];
    if (index === undefined) return false;

    const position = Number(index);
    const leftWindow = context.leftRequestWindows?.[position];
    const rightWindow = context.rightRequestWindows?.[position];
    if (!leftWindow || !rightWindow) return false;

    const response = (root: unknown) => {
      if (!record(root) || !Array.isArray(root.traces)) return;
      const trace = root.traces[position];
      if (
        record(trace) &&
        trace.method === "POST" &&
        trace.responseStatus === 200 &&
        traceEndpoint(root, path)?.endsWith("/oauth2/token") &&
        record(trace.responseBody) &&
        trace.responseBody.token_type === "Bearer" &&
        typeof trace.responseBody.access_token === "string" &&
        typeof trace.responseBody.expires_in === "number"
      ) {
        return trace.responseBody.expires_in;
      }
    };
    const leftTtl = response(normalizedLeft);
    const rightTtl = response(normalizedRight);
    if (leftTtl === undefined || rightTtl === undefined) return false;

    for (const [expiry, ttl, window] of [
      [a, leftTtl, leftWindow],
      [b, rightTtl, rightWindow],
    ] as const) {
      if (
        typeof expiry !== "number" ||
        !Number.isInteger(expiry) ||
        !Number.isInteger(ttl) ||
        expiry - ttl < Math.floor(window.startedAt / 1000) ||
        expiry - ttl > Math.floor(window.finishedAt / 1000)
      ) {
        fail(path, "OAuth access-token expiration is outside its observed issuance window");
      }
    }
    return true;
  }

  function compareOAuthProtocolRetryAfter(path: string, a: unknown, b: unknown): boolean {
    const index = /^traces\.(\d+)\.responseHeaders\.x-retry-after$/.exec(path)?.[1];
    if (index === undefined) return false;
    const position = Number(index);
    const left = context.leftRequestWindows;
    const right = context.rightRequestWindows;
    const denied = left?.[position];
    const counterpart = right?.[position];
    const quota = denied?.oauthProtocolQuota;
    if (!quota || !counterpart?.oauthProtocolQuota) return false;

    const valid = (root: unknown, windows: typeof left, value: unknown) => {
      if (!record(root) || !Array.isArray(root.traces) || !windows) return false;
      const traces = root.traces;
      const current = windows[position]!;
      if (
        traces[position]?.responseStatus !== 429 ||
        current.oauthProtocolQuota?.key !== quota.key ||
        current.oauthProtocolQuota.seconds !== quota.seconds ||
        typeof value !== "string" ||
        !/^[1-9]\d*$/.test(value)
      ) {
        return false;
      }
      const previous = windows.slice(0, position).findLast((window, i) => {
        return window?.oauthProtocolQuota?.key === quota.key && traces[i]?.responseStatus !== 429;
      });
      if (!previous || previous.finishedAt > current.startedAt) return false;

      // Both runtimes ceil the time left since the most recent admitted request.
      const minimum = Math.ceil(quota.seconds + (previous.startedAt - current.finishedAt) / 1000);
      const maximum = Math.ceil(quota.seconds + (previous.finishedAt - current.startedAt) / 1000);
      return Number(value) >= minimum && Number(value) <= maximum;
    };
    if (!valid(normalizedLeft, left, a) || !valid(normalizedRight, right, b)) {
      fail(path, "OAuth retry-after is outside the observed quota window");
    }
    return true;
  }

  function sessions(value: unknown, result = new Map<string, number>()): Map<string, number> {
    if (Array.isArray(value)) {
      for (const child of value) {
        sessions(child, result);
      }
    } else if (record(value) && !claimObject(value)) {
      if (
        typeof value.token === "string" &&
        typeof value.expiresAt === "string" &&
        Number.isFinite(Date.parse(value.expiresAt))
      ) {
        result.set(value.token, Date.parse(value.expiresAt));
      }
      for (const child of Object.values(value)) {
        sessions(child, result);
      }
    }
    return result;
  }

  const leftSessions = sessions(normalizedLeft);
  const rightSessions = sessions(normalizedRight);

  function deviceSessions(
    value: unknown,
    path = "",
    result = new Map<string, number>(),
  ): Map<string, number> {
    if (Array.isArray(value)) {
      value.forEach((child, index) =>
        deviceSessions(child, path ? `${path}.${index}` : `${index}`, result),
      );
    } else if (
      record(value) &&
      !claimObject(value) &&
      !/(?:^|\.)(?:metadata|additionalFields|custom|applicationData)(?:\.|$)/.test(path) &&
      !traceShape(path)
    ) {
      if (
        typeof value.id === "string" &&
        typeof value.userId === "string" &&
        typeof value.token === "string" &&
        typeof value.expiresAt === "string" &&
        Number.isFinite(Date.parse(value.expiresAt))
      ) {
        result.set(value.token, Date.parse(value.expiresAt));
      }
      for (const [key, child] of Object.entries(value)) {
        deviceSessions(child, path ? `${path}.${key}` : key, result);
      }
    }
    return result;
  }

  const leftDeviceSessions = deviceSessions(normalizedLeft);
  const rightDeviceSessions = deviceSessions(normalizedRight);

  function issuedTokens(value: unknown, result = new Set<string>()): Set<string> {
    if (Array.isArray(value)) {
      for (const child of value) {
        issuedTokens(child, result);
      }
    } else if (record(value) && !claimObject(value)) {
      for (const [key, child] of Object.entries(value)) {
        if (applicationField(key)) {
          continue;
        }
        if ((key === "token" || key === "set-ott") && typeof child === "string") {
          result.add(child);
        }
        issuedTokens(child, result);
      }
    }
    return result;
  }

  const leftTokens = issuedTokens(normalizedLeft);
  const rightTokens = issuedTokens(normalizedRight);

  function oneTimeIdentifier(
    value: string,
    tokens: ReadonlySet<string>,
  ): { token: string; mode: "plain" | "hashed" } | undefined {
    const prefix = "one-time-token:";

    if (!value.startsWith(prefix)) {
      return;
    }

    const stored = value.slice(prefix.length);

    for (const token of tokens) {
      if (stored === token) {
        return { token, mode: "plain" };
      }
      if (stored === createHash("sha256").update(token).digest("base64url")) {
        return { token, mode: "hashed" };
      }
    }
  }

  function apiKeyRow(value: Record<string, unknown>): boolean {
    return (
      typeof value.configId === "string" &&
      typeof value.enabled === "boolean" &&
      (value.remaining === null || typeof value.remaining === "number")
    );
  }

  const applicationApiKeyRows = new WeakSet<Record<string, unknown>>();
  const applicationApiKeyLookups = new WeakSet<Record<string, unknown>>();
  const applicationApiKeyIndexes: {
    row: Record<string, unknown>;
    entry: Record<string, unknown>;
    path: string;
  }[] = [];
  function collectApplicationApiKeys(value: unknown, path = "") {
    if (Array.isArray(value)) {
      value.forEach((child, index) =>
        collectApplicationApiKeys(child, path ? `${path}.${index}` : `${index}`),
      );
    } else if (
      record(value) &&
      !traceShape(path) &&
      !/(?:^|\.)(?:metadata|additionalFields|custom|applicationData)(?:\.|$)/.test(path)
    ) {
      if (
        (value.namespace === "hash" || value.namespace === "id") &&
        record(value.lookup) &&
        record(value.value) &&
        apiKeyRow(value.value) &&
        Object.hasOwn(value, "expiresAt")
      ) {
        applicationApiKeyRows.add(value.value);
        if (value.namespace === "hash") applicationApiKeyLookups.add(value.lookup);
        applicationApiKeyIndexes.push({ row: value.value, entry: value, path });
      }
      for (const [key, child] of Object.entries(value)) {
        collectApplicationApiKeys(child, path ? `${path}.${key}` : key);
      }
    }
  }
  collectApplicationApiKeys(normalizedLeft);
  collectApplicationApiKeys(normalizedRight);

  // These are observations from the actual SQLite expressions, not another
  // plaintext issuance. Every such candidate is independently validated below;
  // adding these fields never grants an unchecked identity exception.
  function sqliteApiKeyReceipt(value: Record<string, unknown>): boolean {
    return (
      apiKeyRow(value) && (Object.hasOwn(value, "startHex") || Object.hasOwn(value, "startType"))
    );
  }
  function storedApiKeyReceipt(value: Record<string, unknown>): boolean {
    return sqliteApiKeyReceipt(value) || applicationApiKeyRows.has(value);
  }

  function issuedApiKeys(
    value: unknown,
    path = "",
    result = new Map<string, string>(),
    identities = new Map<string, Record<string, unknown>>(),
  ): Map<string, string> {
    if (Array.isArray(value)) {
      value.forEach((child, index) =>
        issuedApiKeys(child, path ? `${path}.${index}` : `${index}`, result, identities),
      );
    } else if (
      record(value) &&
      !claimObject(value) &&
      !/(?:^|\.)(?:metadata|additionalFields|custom|applicationData)(?:\.|$)/.test(path) &&
      !traceShape(path)
    ) {
      if (
        apiKeyRow(value) &&
        !storedApiKeyReceipt(value) &&
        typeof value.id === "string" &&
        typeof value.key === "string"
      ) {
        const previous = result.get(value.id);
        if (previous !== undefined && previous !== value.key) {
          fail(path, "API key changed for a persisted row");
        }
        result.set(value.id, value.key);
        identities.set(value.id, value);
      }
      for (const [key, child] of Object.entries(value)) {
        issuedApiKeys(child, path ? `${path}.${key}` : key, result, identities);
      }
    }
    return result;
  }

  const leftApiKeyIdentities = new Map<string, Record<string, unknown>>();
  const rightApiKeyIdentities = new Map<string, Record<string, unknown>>();
  const leftApiKeys = issuedApiKeys(normalizedLeft, "", new Map(), leftApiKeyIdentities);
  const rightApiKeys = issuedApiKeys(normalizedRight, "", new Map(), rightApiKeyIdentities);

  function codeUnitBytes(unit: number): number[] {
    if (unit <= 0x7f) {
      return [unit];
    }
    if (unit <= 0x7ff) {
      return [0xc0 | (unit >> 6), 0x80 | (unit & 0x3f)];
    }
    return [0xe0 | (unit >> 12), 0x80 | ((unit >> 6) & 0x3f), 0x80 | (unit & 0x3f)];
  }

  // Find an actual UTF-16 prefix whose WTF-8 encoding equals the persisted
  // bytes. A cut between a surrogate pair encodes its high code unit as three
  // bytes; a complete pair uses ordinary UTF-8. No replacement text is accepted
  // without this derivation and the exact database readback.
  function utf16PrefixUnits(key: string, bytes: Buffer): number | undefined {
    // Current SQLite bindings replace an unpaired UTF-16 unit with U+FFFD.
    // Older rows can contain WTF-8. Require the exact credential prefix and
    // real SQL readback for either representation.
    for (let units = 0; units <= key.length; units++) {
      if (Buffer.from(key.slice(0, units), "utf8").equals(bytes)) return units;
    }
    if (!bytes.length) {
      return 0;
    }
    const prefix: number[] = [];
    for (let index = 0; index < key.length; index++) {
      const unit = key.charCodeAt(index);
      const next = key.charCodeAt(index + 1);

      if (unit >= 0xd800 && unit <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
        if (
          prefix.length + 3 === bytes.length &&
          Buffer.from([...prefix, ...codeUnitBytes(unit)]).equals(bytes)
        ) {
          return index + 1;
        }
        prefix.push(...Buffer.from(key.substring(index, index + 2)));
        index++;
      } else {
        prefix.push(...codeUnitBytes(unit));
      }

      if (prefix.length === bytes.length && Buffer.from(prefix).equals(bytes)) {
        return index + 1;
      }

      if (prefix.length > bytes.length) {
        return;
      }
    }
  }

  type SqliteApiKey = {
    key: string;
    mode: "plain" | "hashed";
    start: string | null;
    units: number | null;
  };

  function sqliteApiKeys(
    value: unknown,
    issued: ReadonlyMap<string, string>,
    identities: ReadonlyMap<string, Record<string, unknown>>,
    path = "",
    result = new Map<string, SqliteApiKey[]>(),
  ): Map<string, SqliteApiKey[]> {
    if (Array.isArray(value)) {
      value.forEach((child, index) =>
        sqliteApiKeys(child, issued, identities, path ? `${path}.${index}` : `${index}`, result),
      );
    } else if (
      record(value) &&
      !/(?:^|\.)(?:metadata|additionalFields|custom|applicationData)(?:\.|$)/.test(path) &&
      !traceShape(path)
    ) {
      if (storedApiKeyReceipt(value)) {
        const application = applicationApiKeyRows.has(value);
        const plaintext = typeof value.id === "string" ? issued.get(value.id) : undefined;
        const identity = typeof value.id === "string" ? identities.get(value.id) : undefined;
        if (application && identity) {
          for (const field of ["referenceId", "configId", "prefix"] as const) {
            if (value[field] !== identity[field]) {
              fail(
                `${path}.${field}`,
                "Application API-key authority differs from its observed issuance",
              );
            }
          }
        }
        const mode =
          plaintext !== undefined && value.key === plaintext
            ? "plain"
            : plaintext !== undefined &&
                value.key === createHash("sha256").update(plaintext).digest("base64url")
              ? "hashed"
              : undefined;

        if (mode === undefined) {
          fail(
            `${path}.key`,
            `${application ? "Application" : "SQLite"} API-key storage is not derived from its observed issuance`,
          );
        }

        let units: number | null | undefined;

        if (application) {
          if (identity && value.start !== identity.start) {
            fail(`${path}.start`, "Application API-key start differs from its observed issuance");
          }
          if (value.start === null) units = null;
          else if (typeof value.start === "string" && plaintext?.startsWith(value.start)) {
            units = value.start.length;
          }
        } else if (value.startType !== "text" && value.startType !== "null") {
          fail(`${path}.startType`, "SQLite API-key storage type is neither text nor null");
        }

        if (
          !application &&
          value.startType === "null" &&
          value.start === null &&
          value.startHex === ""
        ) {
          units = null;
        } else if (
          !application &&
          value.startType === "text" &&
          typeof value.start === "string" &&
          typeof value.startHex === "string" &&
          /^(?:[0-9A-Fa-f]{2})*$/.test(value.startHex)
        ) {
          const bytes = Buffer.from(value.startHex, "hex");
          if (bytes.toString("utf8") !== value.start) {
            fail(`${path}.start`, "SQLite API-key text readback disagrees with its actual bytes");
          } else if (plaintext !== undefined) {
            units = utf16PrefixUnits(plaintext, bytes);
          }
        }

        if (units === undefined) {
          fail(
            `${path}.${application ? "start" : "startHex"}`,
            application
              ? "Application API-key start is not an observed credential prefix"
              : "SQLite API-key bytes are not an actual UTF-16 credential prefix",
          );
        }

        if (
          mode !== undefined &&
          units !== undefined &&
          typeof value.id === "string" &&
          typeof value.key === "string" &&
          (typeof value.start === "string" || value.start === null)
        ) {
          const receipts = result.get(value.id) ?? [];
          receipts.push({ key: value.key, mode, start: value.start, units });
          result.set(value.id, receipts);
        }
      }
      for (const [key, child] of Object.entries(value)) {
        sqliteApiKeys(child, issued, identities, path ? `${path}.${key}` : key, result);
      }
    }
    return result;
  }

  const leftSqliteApiKeys = sqliteApiKeys(normalizedLeft, leftApiKeys, leftApiKeyIdentities);
  const rightSqliteApiKeys = sqliteApiKeys(normalizedRight, rightApiKeys, rightApiKeyIdentities);

  for (const { row, entry, path } of applicationApiKeyIndexes) {
    const lookup = entry.lookup as Record<string, unknown>;
    if (entry.namespace === "hash" ? lookup.key !== row.key : lookup.id !== row.id) {
      fail(`${path}.lookup`, "Application API-key index does not address its stored row");
    }
    if (
      entry.expiresAt !== null &&
      (typeof entry.expiresAt !== "string" || !Number.isFinite(Date.parse(entry.expiresAt)))
    ) {
      fail(`${path}.expiresAt`, "Application API-key expiry is not a valid timestamp");
    }
  }

  function sqliteStorage(
    value: Record<string, unknown>,
    receipts: ReadonlyMap<string, SqliteApiKey[]>,
  ): SqliteApiKey | undefined {
    return typeof value.id === "string"
      ? receipts.get(value.id)?.find((row) => row.key === value.key && row.start === value.start)
      : undefined;
  }

  function observedPrefixUnits(
    value: Record<string, unknown>,
    plaintext: string,
    receipts: ReadonlyMap<string, SqliteApiKey[]>,
  ): number | undefined {
    if (typeof value.start !== "string") {
      return;
    }
    if (typeof value.id === "string") {
      const receipt = receipts.get(value.id)?.find((row) => row.start === value.start);
      if (receipt && receipt.units !== null) {
        return receipt.units;
      }
    }
    return plaintext.startsWith(value.start) ? value.start.length : undefined;
  }

  function entityValues(value: unknown, result = new Set<string>()): Set<string> {
    if (Array.isArray(value)) {
      for (const child of value) {
        entityValues(child, result);
      }
    } else if (record(value) && !claimObject(value)) {
      for (const [key, child] of Object.entries(value)) {
        if (applicationField(key)) {
          continue;
        }
        if (entityKeys.has(key) && typeof child === "string") {
          result.add(child);
        }
        entityValues(child, result);
      }
    }
    return result;
  }

  const leftEntities = entityValues(normalizedLeft);
  const rightEntities = entityValues(normalizedRight);

  const leftMemberIds = new Set<string>();
  const rightMemberIds = new Set<string>();
  const leftKeyIds = new Set<string>();
  const rightKeyIds = new Set<string>();
  const memberReceipt = (value: Record<string, unknown>) =>
    typeof value.id === "string" &&
    typeof value.organizationId === "string" &&
    typeof value.userId === "string" &&
    typeof value.role === "string" &&
    isDate(value.createdAt);

  function observedSelectors(a: unknown, b: unknown, path = "", applicationData = false) {
    if (applicationData || traceShape(path)) {
      return;
    }
    if (Array.isArray(a) && Array.isArray(b)) {
      a.forEach((child, index) =>
        observedSelectors(child, b[index], path ? `${path}.${index}` : `${index}`),
      );
    } else if (record(a) && record(b)) {
      if (claimObject(a) || claimObject(b)) {
        return;
      }

      const leftMember = memberReceipt(a);
      const rightMember = memberReceipt(b);

      if (leftMember) {
        leftMemberIds.add(String(a.id));
      }

      if (rightMember) {
        rightMemberIds.add(String(b.id));
      }

      if (leftMember && rightMember) {
        identity(String(a.id), String(b.id), `${path}.id`, "entity");
      }

      const leftKey = storedApiKeyReceipt(a) && sqliteStorage(a, leftSqliteApiKeys);
      const rightKey = storedApiKeyReceipt(b) && sqliteStorage(b, rightSqliteApiKeys);

      if (leftKey) {
        leftKeyIds.add(String(a.id));
      }

      if (rightKey) {
        rightKeyIds.add(String(b.id));
      }

      if (leftKey && rightKey) {
        identity(String(a.id), String(b.id), `${path}.id`, "entity");
      }

      for (const [key, child] of Object.entries(a)) {
        observedSelectors(
          child,
          b[key],
          path ? `${path}.${key}` : key,
          ["metadata", "additionalFields", "custom", "applicationData"].includes(key),
        );
      }
    }
  }

  observedSelectors(normalizedLeft, normalizedRight);

  function compactPart(value: string, whitespace: boolean): Buffer | undefined {
    const encoded = whitespace ? value.replace(/[ \t\n\r\f]/g, "") : value;

    if (!/^[A-Za-z0-9_-]+={0,2}$/.test(encoded)) {
      return;
    }

    const unpadded = encoded.replace(/=+$/, "");
    const padding = encoded.length - unpadded.length;

    if (
      unpadded.length % 4 === 1 ||
      (padding > 0 && (encoded.length % 4 !== 0 || unpadded.length % 4 === 0))
    ) {
      return;
    }

    return Buffer.from(unpadded, "base64url");
  }

  function jwt(
    value: string,
  ):
    | { header: Record<string, unknown>; payload: Record<string, unknown>; signature: Buffer }
    | undefined {
    const parts = value.split(".");

    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return;
    }

    const headerBytes = compactPart(parts[0], false);
    const payloadBytes = compactPart(parts[1], true);
    const signature = compactPart(parts[2], true);

    if (!headerBytes || !payloadBytes || !signature) {
      return;
    }

    try {
      const header: unknown = JSON.parse(headerBytes.toString());
      const payload: unknown = JSON.parse(payloadBytes.toString());
      if (record(header) && typeof header.alg === "string" && record(payload)) {
        return { header, payload, signature };
      }
    } catch {
      return;
    }
  }

  // Only fixture observations authenticated by the published decoder use this
  // envelope. Application JSON and unrelated JWT-shaped objects stay literal.
  function encryptedAccountCookie(value: Record<string, unknown>): boolean {
    if (
      Object.keys(value).sort().join(",") !== "header,payload,token" ||
      typeof value.token !== "string" ||
      !record(value.header) ||
      !record(value.payload)
    ) {
      return false;
    }

    const parts = value.token.split(".");

    if (parts.length !== 5 || parts[1] !== "") {
      return false;
    }

    const header = compactPart(parts[0] ?? "", false);
    const iv = compactPart(parts[2] ?? "", false);
    const ciphertext = compactPart(parts[3] ?? "", false);
    const tag = compactPart(parts[4] ?? "", false);

    if (
      !header ||
      iv?.length !== 16 ||
      !ciphertext?.length ||
      ciphertext.length % 16 !== 0 ||
      tag?.length !== 32
    ) {
      return false;
    }

    try {
      const decoded: unknown = JSON.parse(header.toString());
      return (
        record(decoded) &&
        decoded.alg === "dir" &&
        decoded.enc === "A256CBC-HS512" &&
        stableJSON(decoded) === stableJSON(value.header)
      );
    } catch {
      return false;
    }
  }

  function stableJSON(value: unknown): string {
    if (Array.isArray(value)) {
      return `[${value.map(stableJSON).join(",")}]`;
    }
    if (record(value)) {
      return `{${Object.keys(value)
        .sort()
        .map((key) => `${JSON.stringify(key)}:${stableJSON(value[key])}`)
        .join(",")}}`;
    }
    return JSON.stringify(value) ?? "undefined";
  }

  function exactCacheCopy(a: unknown, b: unknown): boolean {
    if (Array.isArray(a)) {
      return (
        Array.isArray(b) &&
        a.length === b.length &&
        a.every((child, index) => exactCacheCopy(child, b[index]))
      );
    }
    if (record(a)) {
      return (
        record(b) &&
        Object.keys(a).length === Object.keys(b).length &&
        Object.entries(a).every(
          ([key, child]) => Object.hasOwn(b, key) && exactCacheCopy(child, b[key]),
        )
      );
    }
    return Object.is(a, b);
  }

  const cachePayloadSchema = z.looseObject({
    session: sessionSchema.loose(),
    user: userSchema.loose(),
    updatedAt: z.number(),
    version: z.string().optional(),
  });

  function compactCookieHeaders(
    value: Record<string, unknown>,
  ): { name: string; attributes: string; tombstone: boolean }[] | undefined {
    if (!Object.hasOwn(value, "rawCookies")) {
      return [];
    }

    if (
      !Array.isArray(value.rawCookies) ||
      !value.rawCookies.length ||
      typeof value.token !== "string"
    ) {
      return;
    }

    const result: { name: string; attributes: string; tombstone: boolean }[] = [];
    const live: { name: string; value: string; attributes: string; raw: string }[] = [];

    for (const raw of value.rawCookies) {
      if (typeof raw !== "string") {
        return;
      }

      const cookie = Cookie.parse(raw);

      if (!cookie || !/^better-auth\.session_data(?:\.(?:0|[1-9]\d*))?$/.test(cookie.key)) {
        return;
      }

      const separator = raw.indexOf(";");
      const pair = separator < 0 ? raw : raw.slice(0, separator);
      const attributes = separator < 0 ? "" : raw.slice(separator);
      let decoded: string;

      try {
        decoded = decodeURIComponent(cookie.value);
      } catch {
        return;
      }

      if (pair !== `${cookie.key}=${encodeURIComponent(decoded)}`) {
        return;
      }

      const tombstone = decoded === "" && cookie.maxAge === 0;

      if (decoded === "" && !tombstone) {
        return;
      }

      result.push({ name: cookie.key, attributes, tombstone });

      if (!tombstone) {
        live.push({ name: cookie.key, value: decoded, attributes, raw });
      }
    }

    if (
      !live.length ||
      live.length > 100 ||
      live.map((part) => part.value).join("") !== value.token
    ) {
      return;
    }

    const attributes = live[0]!.attributes;
    const capacity = 4050 - `better-auth.session_data.99=${attributes}`.length;

    if (capacity <= 0) {
      return;
    }

    for (let index = 0; index < live.length; index++) {
      const part = live[index]!;
      const name =
        live.length === 1 ? "better-auth.session_data" : `better-auth.session_data.${index}`;
      if (
        part.name !== name ||
        part.attributes !== attributes ||
        Buffer.byteLength(part.raw) > 4050 ||
        part.value.length !== Math.min(capacity, value.token.length - index * capacity)
      ) {
        return;
      }
    }

    if (live.length !== Math.ceil(value.token.length / capacity)) {
      return;
    }

    return result;
  }

  function authenticatedCompactCache(
    value: Record<string, unknown>,
    start: number,
    finish: number | undefined,
  ): boolean {
    if (
      !context.compactSessionCacheSecret ||
      Object.keys(value).sort().join(",") !==
        (Object.hasOwn(value, "rawCookies")
          ? "decoded,effectiveMaxAgeSeconds,envelope,observedAt,rawCookies,token"
          : "decoded,effectiveMaxAgeSeconds,envelope,observedAt,token") ||
      compactCookieHeaders(value) === undefined ||
      typeof value.effectiveMaxAgeSeconds !== "number" ||
      !value.effectiveMaxAgeSeconds ||
      typeof value.token !== "string" ||
      !/^[A-Za-z0-9_-]+$/.test(value.token) ||
      !record(value.envelope) ||
      Object.keys(value.envelope).sort().join(",") !== "expiresAt,session,signature" ||
      typeof value.observedAt !== "number" ||
      !Number.isFinite(value.observedAt) ||
      value.observedAt < start ||
      value.observedAt > (finish ?? start)
    ) {
      return false;
    }
    try {
      const bytes = Buffer.from(value.token, "base64url");

      if (bytes.toString("base64url") !== value.token) {
        return false;
      }

      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const parsedEnvelope: unknown = JSON.parse(text);

      if (
        JSON.stringify(parsedEnvelope) !== text ||
        JSON.stringify(value.envelope) !== text ||
        !exactCacheCopy(parsedEnvelope, value.envelope)
      ) {
        return false;
      }

      const raw = value.envelope;

      if (
        !record(raw.session) ||
        typeof raw.session.updatedAt !== "number" ||
        !Number.isFinite(raw.session.updatedAt) ||
        raw.session.updatedAt > value.observedAt ||
        typeof raw.signature !== "string" ||
        !/^[A-Za-z0-9_-]{43}$/.test(raw.signature)
      ) {
        return false;
      }

      const signature = Buffer.from(raw.signature, "base64url");
      const mac = (payload: Record<string, unknown>, expiresAt: unknown) =>
        createHmac("sha256", context.compactSessionCacheSecret!)
          .update(JSON.stringify({ ...payload, expiresAt }))
          .digest();
      const expected = mac(raw.session, raw.expiresAt);

      if (
        signature.toString("base64url") !== raw.signature ||
        signature.length !== expected.length ||
        !timingSafeEqual(signature, expected)
      ) {
        return false;
      }

      const clip = (value: number) =>
        Number.isFinite(value) && Math.abs(value) <= 8.64e15 ? Math.trunc(value) : NaN;
      const age = value.effectiveMaxAgeSeconds;
      const earliest = clip(raw.session.updatedAt + age * 1000);
      const latest = clip(value.observedAt + age * 1000);

      if (Number.isNaN(earliest) || Number.isNaN(latest)) {
        if (raw.expiresAt !== null) {
          return false;
        }
      } else if (
        typeof raw.expiresAt !== "number" ||
        !Number.isInteger(raw.expiresAt) ||
        raw.expiresAt < earliest ||
        raw.expiresAt > latest
      ) {
        return false;
      }

      // Independent Source decoder contract: Date revival precedes its HMAC
      // and loose payload schema; complete passthrough fields remain observable.
      const revived = safeJSONParse(text);

      if (!record(revived) || !record(revived.session)) {
        return false;
      }

      const parsed = cachePayloadSchema.safeParse(revived.session);
      const valid =
        typeof revived.expiresAt === "number" &&
        Number.isFinite(revived.expiresAt) &&
        timingSafeEqual(signature, mac(revived.session, revived.expiresAt)) &&
        parsed.success &&
        revived.expiresAt >= value.observedAt &&
        parsed.data.session.expiresAt.getTime() >= value.observedAt;
      return valid
        ? exactCacheCopy(normalizeClientValue(parsed.data), value.decoded)
        : value.decoded === null;
    } catch {
      return false;
    }
  }

  const compactHeaderIssuances = new Map<string, readonly [string, string]>();
  const compactHookSnapshots = new Map<string, readonly [unknown, unknown]>();

  function observedCompactHeaders(a: unknown, b: unknown, path = "", applicationData = false) {
    if (applicationData || traceShape(path)) {
      return;
    }
    if (Array.isArray(a) && Array.isArray(b)) {
      a.forEach((child, index) => observedCompactHeaders(child, b[index], `${path}.${index}`));
    } else if (record(a) && record(b)) {
      if (claimObject(a) || claimObject(b)) {
        return;
      }
      for (const [key, child] of Object.entries(a)) {
        if (key === "compactSessionCache" && record(child) && record(b[key])) {
          const other = b[key];

          if (
            !authenticatedCompactCache(child, context.leftStartedAt, context.leftFinishedAt) ||
            !authenticatedCompactCache(other, context.rightStartedAt, context.rightFinishedAt)
          ) {
            continue;
          }

          const leftCookies = compactCookieHeaders(child);
          const rightCookies = compactCookieHeaders(other);
          const left = child.decoded;
          const right = other.decoded;

          // The signed compact receipt owns the complete callback snapshot,
          // including its outer cache clock. A callback copy cannot own itself.
          if (
            record(left) &&
            record(right) &&
            record(left.user) &&
            record(right.user) &&
            record(left.session) &&
            record(right.session) &&
            left.user.id === left.session.userId &&
            right.user.id === right.session.userId
          ) {
            compactHookSnapshots.set(JSON.stringify([child.token, other.token]), [left, right]);
          }

          if (
            leftCookies?.length !== 1 ||
            rightCookies?.length !== 1 ||
            leftCookies[0]?.name !== "better-auth.session_data" ||
            rightCookies[0]?.name !== "better-auth.session_data" ||
            leftCookies[0].tombstone ||
            rightCookies[0].tombstone ||
            !record(left) ||
            !record(right) ||
            !record(left.user) ||
            !record(right.user) ||
            !record(left.session) ||
            !record(right.session)
          ) {
            continue;
          }

          const pair = JSON.stringify([left.session.token, right.session.token]);
          const issuance = issuances.get(pair);

          if (
            !issuance ||
            !signedCookieIssuances.has(pair) ||
            left.user.id !== left.session.userId ||
            right.user.id !== right.session.userId ||
            issuance.leftUser !== left.user.id ||
            issuance.rightUser !== right.user.id
          ) {
            continue;
          }

          compactHeaderIssuances.set(JSON.stringify([child.token, other.token]), [
            String(left.session.token),
            String(right.session.token),
          ]);
        } else {
          observedCompactHeaders(
            child,
            b[key],
            `${path}.${key}`,
            ["metadata", "additionalFields", "custom", "applicationData"].includes(key),
          );
        }
      }
    }
  }
  observedCompactHeaders(normalizedLeft, normalizedRight);
  function compactHookClock(a: number, b: number, path: string): boolean {
    const match = /^(.*)\.events\.(\d+)\.(current\.)?session\.updatedAt$/.exec(path);
    if (!match) return false;
    const at = (value: unknown, target: string): unknown =>
      target
        .split(".")
        .reduce<unknown>(
          (node, key) =>
            (record(node) || Array.isArray(node)) && Object.hasOwn(node, key)
              ? (node as Record<string, unknown>)[key]
              : undefined,
          value,
        );
    const leftEvent = at(normalizedLeft, `${match[1]}.events.${match[2]}`);
    const rightEvent = at(normalizedRight, `${match[1]}.events.${match[2]}`);
    if (!record(leftEvent) || !record(rightEvent)) return false;
    const stages = ["user-after", "first-after", "second-after"];
    if (!stages.includes(String(leftEvent.stage)) || leftEvent.stage !== rightEvent.stage) {
      return false;
    }
    const left = match[3] ? leftEvent.current : leftEvent;
    const right = match[3] ? rightEvent.current : rightEvent;
    if (
      !record(left) ||
      !record(right) ||
      left.path !== "/get-session" ||
      right.path !== "/get-session" ||
      left.request !== null ||
      right.request !== null ||
      !record(left.headers) ||
      !record(right.headers)
    ) {
      return false;
    }
    const token = (header: unknown): string | undefined => {
      if (typeof header !== "string") return;
      const matches = [...header.matchAll(/(?:^|;\s*)better-auth\.session_data=([^;\s]*)/g)];
      if (matches.length !== 1) return;
      try {
        return decodeURIComponent(matches[0]![1]!);
      } catch {
        return;
      }
    };
    const lt = token(left.headers.cookie);
    const rt = token(right.headers.cookie);
    const receipt = lt && rt ? compactHookSnapshots.get(JSON.stringify([lt, rt])) : undefined;
    if (
      !receipt ||
      !exactCacheCopy(left.session, receipt[0]) ||
      !exactCacheCopy(right.session, receipt[1]) ||
      !record(receipt[0]) ||
      !record(receipt[1]) ||
      a !== receipt[0].updatedAt ||
      b !== receipt[1].updatedAt
    ) {
      fail(path, "getSession cache callback does not match its authenticated input cookie receipt");
    }
    return true;
  }
  function authenticatedSessionCache(
    value: Record<string, unknown>,
    start: number,
    end = start,
  ): boolean {
    if (
      Object.keys(value).sort().join(",") !==
        (Object.hasOwn(value, "authPath") ? "authPath," : "") +
          (value.strategy === "managed"
            ? "decoded,effectiveMaxAgeSeconds,header,jwks,payload,rawCookies,strategy,token"
            : "decoded,effectiveMaxAgeSeconds,header,payload,rawCookies,strategy,token") ||
      !context.sessionCookieSecret ||
      typeof value.token !== "string" ||
      !record(value.header) ||
      !record(value.payload) ||
      !record(value.decoded) ||
      !compactCookieHeaders(value) ||
      value.effectiveMaxAgeSeconds !== 300
    ) {
      return false;
    }
    const secret =
      typeof value.authPath === "string"
        ? context.sessionCookieSecretsByAuthPath?.[value.authPath]
        : context.sessionCookieSecret;
    if (!secret) return false;
    const parts = value.token.split(".");
    try {
      const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString());
      if (!exactCacheCopy(header, value.header)) return false;
      let claims: unknown;
      if (value.strategy === "jwe") {
        if (
          parts.length !== 5 ||
          parts[1] !== "" ||
          header.alg !== "dir" ||
          header.enc !== "A256CBC-HS512"
        ) {
          return false;
        }
        const key = Buffer.from(
          hkdfSync(
            "sha256",
            secret,
            "better-auth-session",
            "BetterAuth.js Generated Encryption Key",
            64,
          ),
        );
        const kid = createHash("sha256")
          .update(JSON.stringify({ k: key.toString("base64url"), kty: "oct" }))
          .digest("base64url");
        if (header.kid !== kid) return false;
        const iv = Buffer.from(parts[2]!, "base64url");
        const ciphertext = Buffer.from(parts[3]!, "base64url");
        const tag = Buffer.from(parts[4]!, "base64url");
        const al = Buffer.alloc(8);
        al.writeBigUInt64BE(BigInt(Buffer.byteLength(parts[0]!) * 8));
        const expected = createHmac("sha512", key.subarray(0, 32))
          .update(parts[0]!)
          .update(iv)
          .update(ciphertext)
          .update(al)
          .digest()
          .subarray(0, 32);
        if (tag.length !== 32 || !timingSafeEqual(tag, expected)) return false;
        const cipher = createDecipheriv("aes-256-cbc", key.subarray(32), iv);
        claims = JSON.parse(Buffer.concat([cipher.update(ciphertext), cipher.final()]).toString());
      } else {
        if (parts.length !== 3) return false;
        const input = Buffer.from(`${parts[0]}.${parts[1]}`);
        const signature = Buffer.from(parts[2]!, "base64url");
        if (value.strategy === "jwt") {
          if (header.alg !== "HS256" || Object.keys(header).join(",") !== "alg") return false;
          const expected = createHmac("sha256", secret).update(input).digest();
          if (signature.length !== expected.length || !timingSafeEqual(signature, expected)) {
            return false;
          }
        } else if (value.strategy === "managed") {
          if (
            header.alg !== "EdDSA" ||
            header.typ !== "better-auth.session-cache+jwt" ||
            !Array.isArray(value.jwks)
          ) {
            return false;
          }
          const jwk = value.jwks.find((key) => record(key) && key.kid === header.kid);
          if (
            !record(jwk) ||
            !verify(null, input, createPublicKey({ key: jwk, format: "jwk" }), signature)
          ) {
            return false;
          }
        } else return false;
        claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString());
      }
      if (
        !record(claims) ||
        !exactCacheCopy(claims, value.payload) ||
        !record(claims.user) ||
        !record(claims.session) ||
        typeof claims.updatedAt !== "number" ||
        claims.updatedAt < start ||
        claims.updatedAt > end ||
        typeof claims.iat !== "number" ||
        claims.iat < Math.floor(claims.updatedAt / 1000) ||
        claims.iat > Math.floor(end / 1000) ||
        typeof claims.exp !== "number" ||
        claims.exp - claims.iat !== 300 ||
        claims.user.id !== claims.session.userId ||
        typeof claims.version !== "string"
      ) {
        return false;
      }
      if (
        value.strategy === "managed" &&
        (claims.sub !== claims.user.id ||
          claims.sid !== claims.session.token ||
          claims.aud !== "better-auth:session-cache" ||
          claims.iss !== "https://session-cache.fixture.test")
      ) {
        return false;
      }
      if (
        value.strategy === "jwe" &&
        (typeof claims.jti !== "string" ||
          !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
            claims.jti,
          ))
      ) {
        return false;
      }
      if (Object.hasOwn(value, "authPath")) {
        const userId = claims.user.id;
        const sessionToken = claims.session.token;
        const ownIssuance = [...issuances.entries()].some(([pair, receipt]) => {
          const [leftToken, rightToken] = JSON.parse(pair) as [string, string];
          return (
            receipt.authPath === value.authPath &&
            signedCookieIssuances.has(pair) &&
            ((receipt.leftUser === userId && leftToken === sessionToken) ||
              (receipt.rightUser === userId && rightToken === sessionToken))
          );
        });
        if (!ownIssuance) return false;
      }
      return exactCacheCopy(claims, value.decoded);
    } catch {
      return false;
    }
  }
  function observedSessionCache(a: unknown, b: unknown) {
    if (Array.isArray(a) && Array.isArray(b)) {
      a.forEach((child, index) => observedSessionCache(child, b[index]));
      return;
    }
    if (!record(a) || !record(b)) return;
    for (const [key, child] of Object.entries(a)) {
      const other = b[key];
      if (
        key === "sessionCache" &&
        record(child) &&
        record(other) &&
        authenticatedSessionCache(child, context.leftStartedAt, context.leftFinishedAt) &&
        authenticatedSessionCache(other, context.rightStartedAt, context.rightFinishedAt)
      ) {
        const leftPayload = child.payload as Record<string, unknown>;
        const rightPayload = other.payload as Record<string, unknown>;
        const leftSession = leftPayload.session as Record<string, unknown>;
        const rightSession = rightPayload.session as Record<string, unknown>;
        const pair = JSON.stringify([leftSession.token, rightSession.token]);
        const issuance = issuances.get(pair);
        if (
          !issuance ||
          !signedCookieIssuances.has(pair) ||
          issuance.leftUser !== leftSession.userId ||
          issuance.rightUser !== rightSession.userId
        ) {
          continue;
        }
        const leftCookies = child.rawCookies as string[];
        const rightCookies = other.rawCookies as string[];
        if (leftCookies.length !== rightCookies.length) continue;
        leftCookies.forEach((raw, index) => {
          const lc = Cookie.parse(raw);
          const rc = Cookie.parse(rightCookies[index]!);
          if (lc && rc && lc.key === rc.key && lc.value && rc.value) {
            compactHeaderIssuances.set(JSON.stringify([lc.value, rc.value]), [
              String(leftSession.token),
              String(rightSession.token),
            ]);
          }
        });
      } else if (!["metadata", "additionalFields", "custom", "applicationData"].includes(key)) {
        observedSessionCache(child, other);
      }
    }
  }
  observedSessionCache(normalizedLeft, normalizedRight);
  function cacheClock(a: number, b: number, path: string) {
    if (a !== b && Math.abs(a - context.leftStartedAt - (b - context.rightStartedAt)) > 1500) {
      fail(path, "compact cache timestamp differs");
    }
  }

  function authenticatedProxyProfile(value: Record<string, unknown>): boolean {
    if (
      Object.keys(value).sort().join(",") !== "payload,token" ||
      typeof value.token !== "string" ||
      !record(value.payload)
    ) {
      return false;
    }
    try {
      const envelope = /^\$ba\$(0|[1-9][0-9]*)\$([0-9a-f]+)$/.exec(value.token);
      const encoded = envelope?.[2] ?? value.token;
      const secret = context.oauthProxyProfileManagedKeys
        ? envelope
          ? context.oauthProxyProfileManagedKeys.keys[Number(envelope[1])]
          : undefined
        : envelope
          ? undefined
          : context.oauthProxyProfileSecret;
      if (!secret || !/^(?:[0-9a-f]{2}){40,}$/.test(encoded)) return false;
      const bytes = Buffer.from(encoded, "hex");
      const key = createHash("sha256").update(secret).digest();
      const plaintext = xchacha20poly1305(key, bytes.subarray(0, 24)).decrypt(bytes.subarray(24));
      const text = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
      const parsed: unknown = JSON.parse(text);
      const exactCopy = (a: unknown, b: unknown): boolean => {
        if (Array.isArray(a)) {
          return (
            Array.isArray(b) &&
            a.length === b.length &&
            a.every((child, index) => exactCopy(child, b[index]))
          );
        }
        if (record(a)) {
          return (
            record(b) &&
            Object.keys(a).length === Object.keys(b).length &&
            Object.entries(a).every(
              ([key, child]) => Object.hasOwn(b, key) && exactCopy(child, b[key]),
            )
          );
        }
        return Object.is(a, b);
      };

      if (
        JSON.stringify(parsed) !== text ||
        JSON.stringify(value.payload) !== text ||
        !exactCopy(parsed, value.payload)
      ) {
        return false;
      }

      // Authentication proves the complete submitted JSON, including schema-invalid
      // or expired input. Endpoint admission remains the primary owner's proof.
      return true;
    } catch {
      return false;
    }
  }

  function proxyProfiles(
    value: unknown,
    path = "",
    applicationData = false,
    result = new Map<string, Record<string, unknown>>(),
  ): Map<string, Record<string, unknown>> {
    if (Array.isArray(value)) {
      value.forEach((child, index) =>
        proxyProfiles(child, path ? `${path}.${index}` : `${index}`, applicationData, result),
      );
    } else if (record(value) && !applicationData && !traceShape(path)) {
      for (const [key, child] of Object.entries(value)) {
        const childPath = path ? `${path}.${key}` : key;
        if (key === "oauthProxyProfile" && record(child) && authenticatedProxyProfile(child)) {
          result.set(String(child.token), child.payload as Record<string, unknown>);
        } else {
          proxyProfiles(
            child,
            childPath,
            ["metadata", "additionalFields", "applicationData", "userInfo", "profile"].includes(
              key,
            ),
            result,
          );
        }
      }
    }
    return result;
  }

  const leftProxyProfiles = proxyProfiles(normalizedLeft);
  const rightProxyProfiles = proxyProfiles(normalizedRight);
  const leftEncryptedClaims = new Map<string, string>();
  const rightEncryptedClaims = new Map<string, string>();

  function rememberEncryptedClaims(
    value: Record<string, unknown>,
    seen: Map<string, string>,
    path: string,
  ) {
    const token = String(value.token);
    const claims = stableJSON(value.payload);
    const previous = seen.get(token);

    if (previous !== undefined && previous !== claims) {
      fail(path, "the same encrypted cookie has different decoded claims");
    }

    seen.set(token, claims);
  }

  function clock(a: number, b: number, path: string) {
    if (
      a !== b &&
      Math.abs(a - context.leftStartedAt / 1000 - (b - context.rightStartedAt / 1000)) > 1.5
    ) {
      fail(path, "JWT timestamp differs");
    }
  }

  function sessionLifetime(
    a: Record<string, unknown>,
    b: Record<string, unknown>,
    path: string,
  ): boolean {
    if (
      a.token_type !== "Bearer" ||
      b.token_type !== "Bearer" ||
      typeof a.access_token !== "string" ||
      typeof b.access_token !== "string" ||
      typeof a.expires_in !== "number" ||
      typeof b.expires_in !== "number"
    ) {
      return false;
    }

    const leftExpiry = leftDeviceSessions.get(a.access_token);
    const rightExpiry = rightDeviceSessions.get(b.access_token);

    if (leftExpiry === undefined || rightExpiry === undefined) {
      return false;
    }

    // The reference floors (absolute persisted expiry - response time) to seconds.
    // Only this proven session relationship gets the one-second floor allowance.
    for (const [ttl, expiry, start, end] of [
      [a.expires_in, leftExpiry, context.leftStartedAt, context.leftFinishedAt],
      [b.expires_in, rightExpiry, context.rightStartedAt, context.rightFinishedAt],
    ]) {
      if (
        typeof ttl !== "number" ||
        typeof expiry !== "number" ||
        typeof start !== "number" ||
        typeof end !== "number"
      ) {
        return false;
      }
      if (
        !Number.isInteger(ttl) ||
        ttl < Math.floor((expiry - end) / 1000) ||
        ttl > Math.floor((expiry - start) / 1000)
      ) {
        fail(path, "session TTL disagrees with persisted expiry and execution interval");
      }
    }

    if (Math.abs(a.expires_in - b.expires_in) > 1) {
      fail(path, "session TTL differs beyond floor boundary");
    }

    if (
      Math.abs(leftExpiry - context.leftStartedAt - (rightExpiry - context.rightStartedAt)) > 1500
    ) {
      fail(path, "persisted session lifetime differs");
    }

    return true;
  }

  function identity(a: string, b: string, path: string, namespace: string) {
    if (!a.trim() || !b.trim()) {
      fail(path, "empty identity or token");
      return;
    }

    const source = `${namespace}:${a}`;
    const target = `${namespace}:${b}`;

    if (
      (identities.has(source) && identities.get(source) !== target) ||
      (reverseIdentities.has(target) && reverseIdentities.get(target) !== source)
    ) {
      fail(path, "identity relationship or token rotation differs");
    } else {
      identities.set(source, target);
      reverseIdentities.set(target, source);
    }
  }

  function sessionHeader(a: string, b: string, path: string, setCookie: boolean): boolean {
    if (!context.sessionCookieSecret) {
      return false;
    }

    // Preserve the complete raw header around its credential: name, spacing,
    // order, every other cookie and all Set-Cookie attributes remain literal.
    const pattern = setCookie
      ? /(?:^|,\s*)((?:__Secure-)?(?:better-auth\.session_token|device-proof\.session_token|configured-device-token))=([^;,\s]*)/g
      : /(?:^|;\s*)((?:__Secure-)?(?:better-auth\.session_token|device-proof\.session_token|configured-device-token))=([^;\s]*)/g;
    const left = [...a.matchAll(pattern)];
    const right = [...b.matchAll(pattern)];

    if (!left.length && !right.length) {
      if (!setCookie) {
        const cache = /(?:^|;\s*)(better-auth\.session_data)=([^;\s]*)/g;
        const lc = [...a.matchAll(cache)];
        const rc = [...b.matchAll(cache)];
        if (!lc.length && !rc.length) return false;
        if (lc.length !== 1 || rc.length !== 1) {
          fail(path, "cache-only cookie presence or duplication differs");
          return true;
        }
        const pair = compactHeaderIssuances.get(JSON.stringify([lc[0]![2], rc[0]![2]]));
        if (!pair) {
          fail(path, "cache-only cookie does not match corresponding authenticated publication");
          return true;
        }
        const scaffold = (raw: string, match: RegExpMatchArray) => {
          const start = match.index! + match[0].length - match[2]!.length;
          return (
            raw.slice(0, start) + "<verified-cache-cookie>" + raw.slice(start + match[2]!.length)
          );
        };
        if (scaffold(a, lc[0]!) !== scaffold(b, rc[0]!)) {
          fail(path, "cache-only cookie header bytes differ");
        }
        identity(pair[0], pair[1], path, "token");
        return true;
      }
      // Individually retained cache headers must address a complete authenticated
      // publication receipt, just like the cache alongside a signed token header.
      const cache = /^(better-auth\.session_data)=([^;,\s]*)/;
      const lc = setCookie ? cache.exec(a) : null;
      const rc = setCookie ? cache.exec(b) : null;
      if (!lc && !rc) return false;
      if (!lc || !rc || lc[1] !== rc[1]) {
        fail(path, "compact cookie presence or name differs");
        return true;
      }
      const leftCookie = Cookie.parse(a);
      const rightCookie = Cookie.parse(b);
      if (lc[2] === "" && rc[2] === "" && leftCookie?.maxAge === 0 && rightCookie?.maxAge === 0) {
        if (a !== b) fail(path, "compact cookie retirement attributes differ");
        return true;
      }
      const pair = compactHeaderIssuances.get(JSON.stringify([lc[2], rc[2]]));
      if (!pair) {
        fail(path, "compact cookie does not match authenticated corresponding session issuance");
        return true;
      }
      if (a.slice(lc[0].length) !== b.slice(rc[0].length)) {
        fail(path, "compact cookie header bytes or attributes differ");
      }
      identity(pair[0], pair[1], path, "token");
      return true;
    }

    if (left.length !== 1 || right.length !== 1 || left[0]![1] !== right[0]![1]) {
      fail(path, "signed session cookie presence or name differs");
      return true;
    }

    const av = left[0]![2]!;
    const bv = right[0]![2]!;
    // A retirement is intentionally unsigned. Preserve every literal header
    // byte, and require a real Max-Age=0 tombstone on both sides.
    const retired = (raw: string, name: string) =>
      raw
        .split(/,\s*(?=[^;,\s]+=)/)
        .map((value) => Cookie.parse(value))
        .find((cookie) => cookie?.key === name);
    if (
      setCookie &&
      av === "" &&
      bv === "" &&
      retired(a, left[0]![1]!)?.maxAge === 0 &&
      retired(b, right[0]![1]!)?.maxAge === 0
    ) {
      if (a !== b) fail(path, "signed session cookie retirement attributes differ");
      return true;
    }
    const ac = signedCookie(av);
    const bc = signedCookie(bv);

    if ("signerSecret" in ac && "signerSecret" in bc && ac.signerSecret !== bc.signerSecret) {
      fail(path, "corresponding session cookie signer differs");
      return true;
    }

    if (ac.error || bc.error) {
      fail(path, ac.error ?? bc.error!);
      return true;
    }

    if (!signedCookieIssuances.has(JSON.stringify([ac.token, bc.token]))) {
      fail(path, "signed session cookie does not match corresponding observed issuance");
      return true;
    }
    const cachePattern = setCookie
      ? /(?:^|,\s*)(better-auth\.session_data(?:\.\d+)?)=([^;,\s]*)/g
      : /(?:^|;\s*)(better-auth\.session_data(?:\.\d+)?)=([^;\s]*)/g;
    const effectiveCache = (raw: string) => {
      const matches = [...raw.matchAll(cachePattern)];
      const base = matches.filter((match) => match[1] === "better-auth.session_data");
      // The live base cookie takes precedence. Unselected chunk bytes remain
      // literal in the complete scaffold, including any duplicate or foreign data.
      return base.length ? base : matches;
    };
    const leftCache = effectiveCache(a);
    const rightCache = effectiveCache(b);
    if (leftCache.length || rightCache.length) {
      if (leftCache.length !== rightCache.length) {
        fail(path, "compact cookie does not match authenticated corresponding session issuance");
        return true;
      }
      for (let index = 0; index < leftCache.length; index++) {
        const lc = leftCache[index]!;
        const rc = rightCache[index]!;
        const pair =
          lc[1] === rc[1] ? compactHeaderIssuances.get(JSON.stringify([lc[2], rc[2]])) : undefined;
        if (!pair || pair[0] !== ac.token || pair[1] !== bc.token) {
          fail(path, "compact cookie does not match authenticated corresponding session issuance");
          return true;
        }
      }
    }

    const scaffold = (raw: string, matches: readonly RegExpMatchArray[]) => {
      for (const match of [...matches].sort((a, b) => b.index! - a.index!)) {
        const value = match[2]!;
        const start = match.index! + match[0].length - value.length;
        raw = `${raw.slice(0, start)}<verified-${match[1]}>${raw.slice(start + value.length)}`;
      }
      return raw;
    };

    if (scaffold(a, [left[0]!, ...leftCache]) !== scaffold(b, [right[0]!, ...rightCache])) {
      fail(path, "signed session cookie header bytes or attributes differ");
    }

    identity(ac.token!, bc.token!, path, "token");
    return true;
  }

  function urlParts(
    value: string,
    base: string,
    oauthBase?: string,
  ): Record<string, unknown> | undefined {
    try {
      const url = new URL(value, base);
      const own = new URL(base);
      // Only these two explicitly configured loopback addresses name the test server.
      const isOwn =
        url.protocol === own.protocol &&
        url.port === own.port &&
        [own.hostname, "127.0.0.1"].includes(url.hostname);
      const resetToken = url.pathname.match(/^(.*\/reset-password\/)([^/]+)$/);
      const scimResource = isOwn
        ? url.pathname.match(
            /^(\/(?:api\/auth|__test\/profiles\/scim(?:-memory|-no-db)?\/api\/auth)\/scim\/v2\/(?:Groups|Users)\/)([^/]+)$/,
          )
        : undefined;
      const pathname = resetToken ? resetToken[1] : scimResource ? scimResource[1] : url.pathname;
      return {
        origin:
          oauthBase &&
          url.origin === new URL(oauthBase).origin &&
          url.pathname.startsWith("/oauth/")
            ? "<oauth-server>"
            : isOwn
              ? "<server>"
              : url.origin,
        username: url.username,
        password: url.password,
        pathname,
        ...(resetToken ? { token: decodeURIComponent(resetToken[2] ?? "") } : {}),
        ...(scimResource ? { id: decodeURIComponent(scimResource[2] ?? "") } : {}),
        hash: url.hash,
        query: Object.fromEntries(
          [...new Set(url.searchParams.keys())]
            .sort()
            .map((key) => [key, url.searchParams.getAll(key)]),
        ),
      };
    } catch {
      return undefined;
    }
  }

  function visit(
    a: unknown,
    b: unknown,
    path: string,
    key: string,
    jwtPayload = false,
    applicationData = false,
    jwtHeader = false,
    encryptedClaims = false,
    urlQueryContext: "url" | "query" | undefined = undefined,
    adminFilterUrl = false,
    compactCache = false,
    proxyProviders: readonly [string | undefined, string | undefined] | undefined = undefined,
    proxyPayload = false,
    owners: readonly string[] = [],
    literalClaims = false,
  ) {
    const rotationIndex = /^traces\.(\d+)\.responseBody\.0$/.exec(path)?.[1];
    const rotationActor =
      rotationIndex === undefined ? undefined : rotationTraceActors.get(rotationIndex);
    if (typeof a === "string" && typeof b === "string") {
      // The rotation scenario authenticates each issued value with the published reader.
      if (rotationActor === "secret-rotation-encrypt") {
        const envelope = /^(\$ba\$\d+\$)?((?:[0-9a-f]{2}){40,})$/;
        const left = envelope.exec(a);
        const right = envelope.exec(b);
        if (!left || !right || left[1] !== right[1] || left[2]?.length !== right[2]?.length) {
          fail(path, "symmetric ciphertext envelope or length differs");
        } else {
          identity(a, b, path, "rotation-ciphertext");
        }
        return;
      }
      if (rotationActor === "secret-rotation-encryptJwe") {
        const left = a.split(".");
        const right = b.split(".");
        if (
          left.length !== 5 ||
          right.length !== 5 ||
          left[0] !== right[0] ||
          left.some((part, index) => part.length !== right[index]?.length)
        ) {
          fail(path, "encrypted JWT header or compact part lengths differ");
        } else {
          identity(a, b, path, "rotation-jwe");
        }
        return;
      }
    }
    const multiTrace = /^traces\.(\d+)\.responseCookies$/.exec(path);

    if (multiTrace && record(a) && record(b) && context.sessionCookieSecret) {
      const index = Number(multiTrace[1]);
      const leftWindow = context.leftRequestWindows?.[index];
      const rightWindow = context.rightRequestWindows?.[index];
      const leftCookies = leftWindow?.issuedMultiSessionCookies ?? [];
      let rightCookies = rightWindow?.issuedMultiSessionCookies ?? [];

      if (leftCookies.length || rightCookies.length) {
        const beforeCookieComparison = differences.length;
        if (leftCookies.length !== rightCookies.length) {
          fail(path, "multi-session cookie count differs");
        }

        const remainingLeft = { ...a };
        const remainingRight = { ...b };
        const scope = (cookie: Cookie) =>
          `${cookie.key};${cookie.domain ?? ""};${cookie.path ?? "/"}`;
        const parsedLeft = leftCookies.map((raw) => Cookie.parse(raw));
        const parsedRight = rightCookies.map((raw) => Cookie.parse(raw));
        const duplicate = (cookies: (Cookie | undefined)[]) => {
          const scopes = cookies.filter((cookie): cookie is Cookie => !!cookie).map(scope);
          const names = cookies
            .filter((cookie): cookie is Cookie => !!cookie)
            .map((cookie) => cookie.key);
          return new Set(scopes).size !== scopes.length || new Set(names).size !== names.length;
        };
        if (duplicate(parsedLeft) || duplicate(parsedRight)) {
          fail(path, "multi-session cookie scope is duplicated");
        }
        const logout = (value: unknown) => {
          if (!record(value) || !Array.isArray(value.traces)) return false;
          const trace = value.traces[index];
          return (
            record(trace) &&
            trace.method === "POST" &&
            trace.responseStatus === 200 &&
            typeof trace.path === "string" &&
            (/^\/(?:api\/auth|__test\/profiles\/[^/]+\/api\/auth)\/sign-out$/.test(trace.path) ||
              (trace.path === "/__test/server-api/bearer" &&
                record(leftWindow?.verificationInput) &&
                record(rightWindow?.verificationInput) &&
                leftWindow.verificationInput.action === "sign-out" &&
                rightWindow.verificationInput.action === "sign-out" &&
                leftWindow.verificationInput.profile === "bearer-composition" &&
                rightWindow.verificationInput.profile === "bearer-composition"))
          );
        };
        // Source verifies logout cookies concurrently and publishes each unique
        // retirement on completion. Align only the complete, authenticated
        // retirement set; all live, mixed, unknown and duplicate arrays retain
        // their original positional comparison.
        if (
          leftCookies.length > 1 &&
          leftCookies.length === rightCookies.length &&
          logout(normalizedLeft) &&
          logout(normalizedRight) &&
          !duplicate(parsedLeft) &&
          !duplicate(parsedRight) &&
          parsedLeft.every((cookie) => cookie?.value === "" && cookie.maxAge === 0) &&
          parsedRight.every((cookie) => cookie?.value === "" && cookie.maxAge === 0)
        ) {
          const rightByName = new Map(
            parsedRight.map((cookie, position) => [cookie!.key, position]),
          );
          for (const cookie of parsedLeft) {
            const retired = issuedMultiNames.get(cookie!.key);
            if (retired && scope(cookie!) !== retired.leftScope) {
              fail(path, "multi-session retirement scope differs from observed issuance");
            }
          }
          for (const cookie of parsedRight) {
            const retired = [...issuedMultiNames.values()].find(
              (issued) => issued.right === cookie!.key,
            );
            if (retired && scope(cookie!) !== retired.rightScope) {
              fail(path, "multi-session retirement scope differs from observed issuance");
            }
          }
          const aligned: string[] = [];
          const used = new Set<number>();
          for (const cookie of parsedLeft) {
            const retired = issuedMultiNames.get(cookie!.key);
            const position = retired && rightByName.get(retired.right);
            const other = position === undefined ? undefined : parsedRight[position];
            const pair = retired && JSON.stringify([retired.leftToken, retired.rightToken]);
            if (
              !retired ||
              position === undefined ||
              !other ||
              used.has(position) ||
              scope(cookie!) !== retired.leftScope ||
              scope(other) !== retired.rightScope ||
              !cookie!.key.endsWith(`_multi-${retired.leftToken.toLowerCase()}`) ||
              !other.key.endsWith(`_multi-${retired.rightToken.toLowerCase()}`) ||
              !signedCookieIssuances.has(pair!) ||
              identities.get(`token:${retired.leftToken}`) !== `token:${retired.rightToken}`
            ) {
              break;
            }
            used.add(position);
            aligned.push(rightCookies[position]!);
          }
          if (aligned.length === leftCookies.length) rightCookies = aligned;
        }

        for (
          let position = 0;
          position < Math.max(leftCookies.length, rightCookies.length);
          position++
        ) {
          const leftRaw = leftCookies[position];
          const rightRaw = rightCookies[position];

          if (!leftRaw || !rightRaw) {
            continue;
          }

          const leftCookie = Cookie.parse(leftRaw);
          const rightCookie = Cookie.parse(rightRaw);
          const leftName = /^(.*?)_multi-(.+)$/.exec(leftCookie?.key ?? "");
          const rightName = /^(.*?)_multi-(.+)$/.exec(rightCookie?.key ?? "");

          if (
            !leftCookie ||
            !rightCookie ||
            !leftName ||
            !rightName ||
            leftName[1] !== rightName[1]
          ) {
            fail(path, "multi-session cookie prefix or encoding differs");
            continue;
          }

          const retired = issuedMultiNames.get(leftCookie.key);
          const tombstone =
            leftCookie.value === "" &&
            rightCookie.value === "" &&
            leftCookie.maxAge === 0 &&
            rightCookie.maxAge === 0 &&
            retired?.right === rightCookie.key;
          const leftSigned = tombstone
            ? { token: retired!.leftToken }
            : signedCookie(leftCookie.value);
          const rightSigned = tombstone
            ? { token: retired!.rightToken }
            : signedCookie(rightCookie.value);

          if (
            !leftSigned.token ||
            !rightSigned.token ||
            leftName[2] !== leftSigned.token.toLowerCase() ||
            rightName[2] !== rightSigned.token.toLowerCase()
          ) {
            fail(path, "multi-session cookie name does not identify its signed credential");
            continue;
          }

          const pair = JSON.stringify([leftSigned.token, rightSigned.token]);
          const leftPrimary = leftWindow?.issuedSessionCookie;
          const rightPrimary = rightWindow?.issuedSessionCookie;
          const primary =
            issuedCookie(leftPrimary, leftSigned.token) &&
            issuedCookie(rightPrimary, rightSigned.token);

          if (
            (!tombstone && !signedCookieIssuances.has(pair) && !primary) ||
            identities.get(`token:${leftSigned.token}`) !== `token:${rightSigned.token}`
          ) {
            fail(
              path,
              "multi-session credential lacks corresponding observed issuance and ownership",
            );
            continue;
          }

          if (!tombstone) {
            issuedMultiNames.set(leftCookie.key, {
              right: rightCookie.key,
              leftToken: leftSigned.token,
              rightToken: rightSigned.token,
              leftScope: scope(leftCookie),
              rightScope: scope(rightCookie),
            });
          }

          const scaffold = (raw: string, cookie: Cookie) =>
            raw.replace(`${cookie.key}=${cookie.value}`, `${leftName[1]}_multi-<issued>=<signed>`);

          if (scaffold(leftRaw, leftCookie) !== scaffold(rightRaw, rightCookie)) {
            fail(path, "multi-session cookie bytes, order or attributes differ");
          }

          const leftKey = scope(leftCookie);
          const rightKey = scope(rightCookie);

          if (!Object.hasOwn(a, leftKey) || !Object.hasOwn(b, rightKey)) {
            fail(path, "multi-session cookie scope observation is missing");
          } else {
            visit(a[leftKey], b[rightKey], `${path}.multi-${position}`, "");
          }

          delete remainingLeft[leftKey];
          delete remainingRight[rightKey];
        }

        visit(remainingLeft, remainingRight, `${path}.literal`, "");
        if (exactTraceCookies && differences.length === beforeCookieComparison) {
          exactTraceCookies(
            index,
            a,
            b,
            (scope) => literalCookieHttpOnly?.has(`${path}.literal.${scope}.httpOnly`) === true,
          );
        }
        return;
      }
    }

    if (
      !applicationData &&
      !jwtPayload &&
      !traceShape(path) &&
      !/(?:^|\.)(?:metadata|custom|additionalFields|applicationData)(?:\.|$)/.test(path) &&
      record(a) &&
      record(b)
    ) {
      const complete =
        record(a.request) &&
        record(a.before) &&
        record(a.snapshot) &&
        record(a.set) &&
        record(b.request) &&
        record(b.before) &&
        record(b.snapshot) &&
        record(b.set);
      const cacheSet =
        a.operation === "set" &&
        b.operation === "set" &&
        typeof a.key === "string" &&
        a.key.startsWith("verification:") &&
        typeof b.key === "string" &&
        b.key.startsWith("verification:") &&
        "rawValue" in a &&
        "rawValue" in b;
      const otpDelivery = verificationPublications.find(
        (pair) =>
          pair.kind === "otp" &&
          pair.valid &&
          samePublication(a, pair.left.delivery) &&
          samePublication(b, pair.right.delivery),
      );

      if (otpDelivery) {
        for (const field of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
          const child = `${path}.${field}`;
          if (!Object.hasOwn(a, field) || !Object.hasOwn(b, field)) {
            fail(child, "field presence differs");
          } else if (field === "otp") {
            identity(String(a.otp), String(b.otp), child, "token");
          } else {
            visit(a[field], b[field], child, field);
          }
        }
        return;
      }

      const observed =
        (complete || cacheSet) &&
        verificationPublications.some(
          (pair) =>
            samePublication(a, complete ? pair.left : pair.left.set) ||
            samePublication(b, complete ? pair.right : pair.right.set),
        );

      if (observed) {
        const receipt = verificationPublications.find(
          (pair) =>
            samePublication(a, complete ? pair.left : pair.left.set) &&
            samePublication(b, complete ? pair.right : pair.right.set),
        );
        if (!receipt?.valid) {
          fail(
            `${path}.${complete ? "set." : ""}ttl`,
            "verification TTL lacks its exact issuing-request publication proof",
          );
        } else {
          const snapshot = (
            left: Record<string, unknown>,
            right: Record<string, unknown>,
            target: string,
          ) => {
            approveVerificationSnapshot(left, right, receipt);
            for (const field of [
              ...new Set([...Object.keys(left), ...Object.keys(right)]),
            ].sort()) {
              const child = `${target}.${field}`;
              if (!Object.hasOwn(left, field) || !Object.hasOwn(right, field)) {
                fail(child, "field presence differs");
              } else if (field === "identifier" && receipt.kind === "oauth") {
                identity(
                  String(left.identifier),
                  String(right.identifier),
                  child,
                  "verification-identifier",
                );
              } else if (field === "value" && receipt.kind === "otp") {
                const [leftCode, leftCounter] = String(left.value).split(":");
                const [rightCode, rightCounter] = String(right.value).split(":");
                identity(leftCode!, rightCode!, `${child}.otp`, "token");
                visit(leftCounter, rightCounter, `${child}.counter`, "counter");
              } else if (field === "value" && receipt.kind === "transfer") {
                identity(String(left.value), String(right.value), child, "token");
              } else if (field === "value" && receipt.kind === "oauth") {
                const a = JSON.parse(String(left.value));
                const b = JSON.parse(String(right.value));
                for (const key of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
                  const target = `${child}.${key}`;
                  if (!Object.hasOwn(a, key) || !Object.hasOwn(b, key)) {
                    fail(target, "field presence differs");
                  } else if (key === "expiresAt") {
                    continue; // Each exact 600s deadline was independently admitted.
                  } else if (key === "codeVerifier") {
                    identity(a[key], b[key], target, "code-verifier");
                  } else if (key === "oauthState") {
                    identity(a[key], b[key], target, "state");
                  } else {
                    visit(a[key], b[key], target, key);
                  }
                }
              } else {
                visit(
                  left[field],
                  right[field],
                  child,
                  field,
                  false,
                  false,
                  false,
                  false,
                  undefined,
                  false,
                  false,
                  undefined,
                  false,
                  dateOwners(left, right),
                );
              }
            }
          };
          const set = (
            left: Record<string, unknown>,
            right: Record<string, unknown>,
            target: string,
          ) => {
            for (const field of [
              ...new Set([...Object.keys(left), ...Object.keys(right)]),
            ].sort()) {
              const child = `${target}.${field}`;

              if (!Object.hasOwn(left, field) || !Object.hasOwn(right, field)) {
                fail(child, "field presence differs");
                continue;
              }

              if (["ttl", "executedAt", "storedAt", "storageExpiresAt"].includes(field)) {
                continue;
              }

              if (field === "key" && receipt.kind === "oauth") {
                identity(
                  String(left.key).slice("verification:".length),
                  String(right.key).slice("verification:".length),
                  child,
                  "verification-identifier",
                );
              } else if (field === "rawValue") {
                snapshot(
                  JSON.parse(String(left.rawValue)),
                  JSON.parse(String(right.rawValue)),
                  child,
                );
              } else if (field === "value") {
                snapshot(
                  left.value as Record<string, unknown>,
                  right.value as Record<string, unknown>,
                  child,
                );
              } else {
                visit(left[field], right[field], child, field);
              }
            }
          };

          if (cacheSet) {
            set(a, b, path);
          } else {
            for (const field of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
              const child = `${path}.${field}`;

              if (!Object.hasOwn(a, field) || !Object.hasOwn(b, field)) {
                fail(child, "field presence differs");
                continue;
              }

              const av = a[field] as Record<string, unknown>;
              const bv = b[field] as Record<string, unknown>;

              if (field === "set") {
                set(av, bv, child);
              } else if (field === "snapshot") {
                snapshot(av, bv, child);
              } else if (field === "before") {
                for (const key of [...new Set([...Object.keys(av), ...Object.keys(bv)])].sort()) {
                  if (!Object.hasOwn(av, key) || !Object.hasOwn(bv, key)) {
                    fail(`${child}.${key}`, "field presence differs");
                    continue;
                  }
                  if (key === "executedAt") {
                    continue;
                  }
                  if (key === "snapshot") {
                    snapshot(
                      av.snapshot as Record<string, unknown>,
                      bv.snapshot as Record<string, unknown>,
                      `${child}.snapshot`,
                    );
                  } else {
                    visit(av[key], bv[key], `${child}.${key}`, key);
                  }
                }
              } else if (field === "request") {
                for (const key of [...new Set([...Object.keys(av), ...Object.keys(bv)])].sort()) {
                  if (!Object.hasOwn(av, key) || !Object.hasOwn(bv, key)) {
                    fail(`${child}.${key}`, "field presence differs");
                    continue;
                  }
                  if (["startedAt", "finishedAt"].includes(key)) {
                    continue;
                  }
                  if (
                    key === "cookie" &&
                    typeof av.cookie === "string" &&
                    typeof bv.cookie === "string"
                  ) {
                    visit(
                      { headers: { cookie: av.cookie } },
                      { headers: { cookie: bv.cookie } },
                      child,
                      "",
                    );
                  } else {
                    visit(av[key], bv[key], `${child}.${key}`, key, false, key === "body");
                  }
                }
              } else {
                visit(a[field], b[field], child, field);
              }
            }
          }

          return;
        }
      }
    }

    if (
      literalClaims &&
      typeof a === "string" &&
      typeof b === "string" &&
      !claimEvidence.has(claimPair(key, a, b)) &&
      !(isDate(a) && isDate(b) && approvedDate(owners, key, a, b))
    ) {
      if (a !== b) {
        fail(path, "value or type differs");
      }
      return;
    }

    const leftEndpoint = traceEndpoint(normalizedLeft, path);
    const rightEndpoint = traceEndpoint(normalizedRight, path);

    if (
      leftEndpoint &&
      leftEndpoint === rightEndpoint &&
      typeof a === "string" &&
      typeof b === "string"
    ) {
      if (
        key === "totpURI" &&
        /^traces\.\d+\.responseBody\.totpURI$/.test(path) &&
        /\/two-factor\/(?:enable|get-totp-uri)$/.test(leftEndpoint)
      ) {
        try {
          const leftURI = new URL(a);
          const rightURI = new URL(b);
          const leftSecret = leftURI.searchParams.get("secret");
          const rightSecret = rightURI.searchParams.get("secret");

          if (
            leftURI.searchParams.getAll("secret").length !== 1 ||
            rightURI.searchParams.getAll("secret").length !== 1
          ) {
            fail(path, "TOTP URI must contain exactly one secret");
            return;
          }

          if (
            leftURI.protocol !== "otpauth:" ||
            rightURI.protocol !== "otpauth:" ||
            leftURI.hostname !== "totp" ||
            rightURI.hostname !== "totp" ||
            !leftSecret ||
            !rightSecret ||
            !/^[A-Z2-7]+=*$/.test(leftSecret) ||
            !/^[A-Z2-7]+=*$/.test(rightSecret) ||
            leftSecret.length !== rightSecret.length
          ) {
            fail(path, "TOTP secret encoding or URI protocol differs");
            return;
          }

          identity(leftSecret, rightSecret, `${path}.secret`, "totp-secret");
          leftURI.searchParams.set("secret", "<generated>");
          rightURI.searchParams.set("secret", "<generated>");

          if (leftURI.href !== rightURI.href) {
            fail(path, "TOTP URI configuration differs");
          }
        } catch {
          fail(path, "invalid TOTP URI");
        }
        return;
      }
      if (
        key === "backupCodes" &&
        /^traces\.\d+\.responseBody\.backupCodes\.\d+$/.test(path) &&
        /\/two-factor\/(?:enable|generate-backup-codes)$/.test(leftEndpoint) &&
        !leftEndpoint.includes("two-factor-backup-custom")
      ) {
        if (
          !/^[a-zA-Z0-9-]+$/.test(a) ||
          !/^[a-zA-Z0-9-]+$/.test(b) ||
          a.replace(/[a-zA-Z0-9]/g, "x") !== b.replace(/[a-zA-Z0-9]/g, "x")
        ) {
          fail(path, "backup-code format differs");
        }
        // A one-character code can legitimately recur across independent
        // enable/regenerate operations. Keep its identity scoped to its issuer.
        identity(a, b, path, a.length <= 2 ? `backup-code:${leftEndpoint}` : "backup-code");
        return;
      }
      if (key === "responseBody" && /\/(?:reference|docs)$/.test(leftEndpoint)) {
        const embedded =
          /<script\s+id="api-reference"\s+type="application\/json">\s*([^]*?)\s*<\/script>/;
        const am = embedded.exec(a);
        const bm = embedded.exec(b);

        if (am?.[1] && bm?.[1]) {
          try {
            visit(
              { frame: a.replace(am[1], "<document>"), document: JSON.parse(am[1]) },
              { frame: b.replace(bm[1], "<document>"), document: JSON.parse(bm[1]) },
              path,
              "",
            );
            return;
          } catch {
            fail(path, "invalid embedded OpenAPI document");
            return;
          }
        }
      }
    }

    if (key === "expires_at" && !applicationData && compareOAuthTokenExpiry(path, a, b)) {
      return;
    }

    if (key === "x-retry-after" && compareOAuthProtocolRetryAfter(path, a, b)) {
      return;
    }

    if (
      path === "observation.issued.expires_at" &&
      typeof a === "number" &&
      typeof b === "number"
    ) {
      for (const [root, expiry, start, end] of [
        [normalizedLeft, a, context.leftStartedAt, context.leftFinishedAt ?? context.leftStartedAt],
        [
          normalizedRight,
          b,
          context.rightStartedAt,
          context.rightFinishedAt ?? context.rightStartedAt,
        ],
      ] as const) {
        const observation = record(root) && record(root.observation) ? root.observation : undefined;
        const issued = observation && record(observation.issued) ? observation.issued : undefined;
        if (
          !issued ||
          typeof observation?.clientId !== "string" ||
          !record(observation.authorizationSession) ||
          !record(observation.authorizationSession.session) ||
          typeof issued.id_token !== "string" ||
          typeof issued.access_token !== "string" ||
          issued.expires_in !== 3600 ||
          !Number.isInteger(expiry) ||
          expiry - 3600 < Math.floor(start / 1000) ||
          expiry - 3600 > Math.floor(end / 1000)
        ) {
          fail(path, "OIDC access-token expiration is outside its observed issuance window");
        }
      }
      return;
    }

    if (
      !applicationData &&
      !jwtPayload &&
      key === "client_id_issued_at" &&
      typeof a === "number" &&
      typeof b === "number"
    ) {
      if (
        !clientIssuanceClock(
          normalizedLeft,
          path,
          a,
          context.leftRequestWindows,
          context.leftStartedAt,
          context.leftFinishedAt ?? context.leftStartedAt,
        ) ||
        !clientIssuanceClock(
          normalizedRight,
          path,
          b,
          context.rightRequestWindows,
          context.rightStartedAt,
          context.rightFinishedAt ?? context.rightStartedAt,
        )
      ) {
        fail(path, "client issuance timestamp is outside its observed creation window");
      }
      return;
    }

    if (proxyPayload && key === "timestamp" && typeof a === "number" && typeof b === "number") {
      if (a !== b && Math.abs(a - context.leftStartedAt - (b - context.rightStartedAt)) > 1500) {
        fail(path, "OAuth proxy profile timestamp differs");
      }
      return;
    }

    if (
      !applicationData &&
      !jwtPayload &&
      !traceShape(path) &&
      typeof a === "number" &&
      typeof b === "number" &&
      compactHookClock(a, b, path)
    ) {
      return;
    }

    if (
      compactCache &&
      typeof a === "number" &&
      typeof b === "number" &&
      /\.compactSessionCache\.(?:envelope\.expiresAt|(?:envelope\.session|decoded)\.updatedAt)$/.test(
        `.${path}`,
      )
    ) {
      cacheClock(a, b, path);
      return;
    }

    if (
      typeof a === "string" &&
      typeof b === "string" &&
      !traceShape(path) &&
      !/(?:^|\.)(?:metadata|additionalFields|custom|applicationData)(?:\.|$)/.test(path)
    ) {
      if (/^traces\.\d+\.responseHeaders\.set-auth-token$/.test(path)) {
        const index = Number(path.split(".")[1]);
        const left = context.leftRequestWindows?.[index];
        const right = context.rightRequestWindows?.[index];
        const cookieToken = (cookie: string | undefined) =>
          cookie && signedCookie(cookie.slice(cookie.indexOf("=") + 1)).token;
        const at = cookieToken(left?.issuedSessionCookie);
        const bt = cookieToken(right?.issuedSessionCookie);
        const observed = (
          root: unknown,
          windows: ComparisonContext["leftRequestWindows"],
          token: string,
        ) => {
          if (!record(root) || !Array.isArray(root.traces)) return false;
          const producer = root.traces[index];
          return (
            record(producer) &&
            producer.path === "/__test/oauth-popup/server-callback" &&
            producer.responseStatus === 200 &&
            root.traces.some((trace, position) => {
              if (
                position <= index ||
                !record(trace) ||
                trace.path !== "/__test/profiles/oauth-popup/api/auth/get-session" ||
                trace.responseStatus !== 200 ||
                !record(trace.responseBody)
              ) {
                return false;
              }
              const body = trace.responseBody;
              return (
                record(body.user) &&
                record(body.session) &&
                body.user.id === body.session.userId &&
                body.session.token === token &&
                issuedCookie(windows?.[position]?.sessionCookie, token)
              );
            })
          );
        };
        if (
          at &&
          bt &&
          left?.issuedSessionCookie &&
          right?.issuedSessionCookie &&
          decodeURIComponent(
            left.issuedSessionCookie.slice(left.issuedSessionCookie.indexOf("=") + 1),
          ) === a &&
          decodeURIComponent(
            right.issuedSessionCookie.slice(right.issuedSessionCookie.indexOf("=") + 1),
          ) === b &&
          observed(normalizedLeft, context.leftRequestWindows, at) &&
          observed(normalizedRight, context.rightRequestWindows, bt)
        ) {
          identity(at, bt, path, "token");
          return;
        }
      }
      if (
        key === "redirectURI" &&
        ssoMemoryRedirect(normalizedLeft, path, a, context.leftBaseURL) &&
        ssoMemoryRedirect(normalizedRight, path, b, context.rightBaseURL)
      ) {
        return;
      }
      if (key === "message" && /^traces\.\d+\.responseErrorBody\.message$/.test(path)) {
        const errorPath = path.replace(".responseErrorBody.", ".responseBody.");
        const issuerMismatch =
          /^OIDC issuer mismatch: Discovered issuer "(http:\/\/127\.0\.0\.1:\d+)" does not match configured issuer "\1\/"$/;
        const peerRedirect =
          /^(The discoveryEndpoint \(http:\/\/127\.0\.0\.1:)\d+(\/\.well-known\/openid-configuration\) returned an HTTP \d{3} redirect\. Configure the final OIDC endpoint URL instead of a redirecting URL\.)$/;
        const leftRedirect = peerRedirect.exec(a);
        const rightRedirect = peerRedirect.exec(b);
        if (
          traceEndpoint(normalizedLeft, errorPath) === "/__test/server-api/sso" &&
          traceEndpoint(normalizedRight, errorPath) === "/__test/server-api/sso" &&
          ((issuerMismatch.test(a) && issuerMismatch.test(b)) ||
            (leftRedirect && rightRedirect && leftRedirect[2] === rightRedirect[2]))
        ) {
          // Each synthetic IdP listens on a different port.
          return;
        }
      }
      if (
        key === "error_description" &&
        /^traces\.\d+\.responseErrorBody\.error_description$/.test(path)
      ) {
        const errorPath = path.replace(".responseErrorBody.", ".responseBody.");
        const leftPath = traceEndpoint(normalizedLeft, errorPath);
        const rightPath = traceEndpoint(normalizedRight, errorPath);
        const missingLink = /^client (\S+) is not linked to resource\(s\) (.+)$/;
        const leftLink = missingLink.exec(a);
        const rightLink = missingLink.exec(b);
        const sameResource = leftLink && rightLink && leftLink[2] === rightLink[2];
        const leftOwner =
          /^unable to provide scopes to (\S+)$/.exec(a)?.[1] ??
          (sameResource ? leftLink[1] : undefined);
        const rightOwner =
          /^unable to provide scopes to (\S+)$/.exec(b)?.[1] ??
          (sameResource ? rightLink[1] : undefined);
        if (
          leftPath === "/__test/server-api/oauth-provider-clients" &&
          rightPath === leftPath &&
          leftOwner &&
          rightOwner &&
          leftEntities.has(leftOwner) &&
          rightEntities.has(rightOwner)
        ) {
          // Only identities already observed in real entity outputs may alias this rejection target.
          identity(leftOwner, rightOwner, path, "entity");
          return;
        }
      }
      if (
        !applicationData &&
        !jwtPayload &&
        (/\.headers\.(?:cookie|set-cookie)$/.test(path) ||
          /\.result\.value\.cookies\.\d+$/.test(path)) &&
        sessionHeader(a, b, path, key === "set-cookie" || /\.cookies\.\d+$/.test(path))
      ) {
        return;
      }

      if (
        !applicationData &&
        !jwtPayload &&
        (key === "keyId" || (key === "memberIdOrEmail" && !a.includes("@") && !b.includes("@")))
      ) {
        const leftKnown = key === "keyId" ? leftKeyIds : leftMemberIds;
        const rightKnown = key === "keyId" ? rightKeyIds : rightMemberIds;
        if (leftKnown.has(a) || rightKnown.has(b)) {
          if (!leftKnown.has(a) || !rightKnown.has(b)) {
            fail(path, "server selector lacks its observed entity on both sides");
          } else {
            identity(a, b, path, "entity");
          }
          return;
        }
      }

      if (key === "profile" && urlQueryContext === "query" && proxyProviders) {
        const leftPayload = leftProxyProfiles.get(a);
        const rightPayload = rightProxyProfiles.get(b);

        if (!leftPayload || !rightPayload) {
          if (a !== b) {
            fail(path, "unverified OAuth proxy URL profile differs literally");
          }
        } else {
          const provider = (payload: Record<string, unknown>) =>
            record(payload.account) && typeof payload.account.providerId === "string"
              ? payload.account.providerId
              : undefined;
          const leftProvider = provider(leftPayload);
          const rightProvider = provider(rightPayload);

          if (
            leftProvider !== undefined &&
            rightProvider !== undefined &&
            proxyProviders[0] !== undefined &&
            proxyProviders[1] !== undefined &&
            (leftProvider === proxyProviders[0]) !== (rightProvider === proxyProviders[1])
          ) {
            fail(path, "OAuth proxy provider-route relationship differs");
          }

          identity(a, b, path, "token");
        }

        return;
      }

      if (key === "teamId" && (a.includes(",") || b.includes(","))) {
        const leftTeams = a.split(",");
        const rightTeams = b.split(",");

        if (leftTeams.length !== rightTeams.length) {
          fail(path, "team selection length differs");
        }

        leftTeams.forEach((team, index) => {
          const other = rightTeams[index];
          if (other === undefined) {
            return;
          }
          identity(team, other, `${path}.${index}`, "entity");
        });
        return;
      }

      const leftJwt = jwt(a);
      const rightJwt = jwt(b);

      if (leftJwt || rightJwt) {
        if (!leftJwt || !rightJwt) {
          fail(path, "JWT structure differs");
          return;
        }

        identity(a, b, path, "jwt");
        visit(leftJwt.header, rightJwt.header, `${path}.header`, "", false, false, true);
        visit(
          oidcClaims(normalizedLeft, leftJwt.payload, leftJwt.header, path),
          oidcClaims(normalizedRight, rightJwt.payload, rightJwt.header, path),
          `${path}.payload`,
          "",
          true,
          false,
          false,
          false,
          undefined,
          false,
          false,
          undefined,
          false,
          [],
          true,
        );

        if (leftJwt.signature.length !== rightJwt.signature.length) {
          fail(path, "JWT signature length differs");
        }

        return;
      }

      // Published cache sessionSchema coerces [] to an empty userId. This is
      // literal agreement at that field, never an empty identity bijection.
      if (key === "userId" && /(?:^|\.)session\.userId$/.test(path) && a === "" && b === "") {
        return;
      }

      if (
        key === "value" &&
        /\.members\.\d+\.value$/.test(path) &&
        leftEntities.has(a) &&
        rightEntities.has(b)
      ) {
        identity(a, b, path, "entity");
        return;
      }

      if (entityKeys.has(key) && !path.endsWith(".rp.id")) {
        // Pinned custom OAuth client ID generators preserve empty strings.
        // These compare literally and cannot alias nonempty identifiers.
        if ((key === "client_id" || key === "clientId") && (!a.trim() || !b.trim())) {
          if (a !== b) fail(path, "literal empty OAuth client ID differs");
        } else if (urlQueryContext === "query" && !a.trim() && !b.trim()) {
          if (a !== b) {
            fail(path, "literal empty URL selector differs");
          }
        } else {
          identity(a, b, path, "entity");
        }
        return;
      }

      if (
        key === "identifier" &&
        (a.startsWith("one-time-token:") || b.startsWith("one-time-token:"))
      ) {
        const leftIdentifier = oneTimeIdentifier(a, leftTokens);
        const rightIdentifier = oneTimeIdentifier(b, rightTokens);
        if (leftIdentifier || rightIdentifier) {
          if (!leftIdentifier || !rightIdentifier || leftIdentifier.mode !== rightIdentifier.mode) {
            fail(path, "one-time-token storage derivation differs");
          } else {
            identity(leftIdentifier.token, rightIdentifier.token, path, "token");
          }
          return;
        }
      }

      if (
        urlQueryContext === "query" &&
        key === "code" &&
        /^[A-Za-z0-9]{32}$/.test(a) &&
        /^[A-Za-z0-9]{32}$/.test(b)
      ) {
        identity(a, b, path, "token");
        return;
      }
      if (urlQueryContext === "query" && key === "SAMLRequest") {
        try {
          visit(samlLogoutProjection(a), samlLogoutProjection(b), `${path}.logout`, "");
        } catch {
          fail(path, "invalid published SAML logout request");
        }
        return;
      }
      const opaqueKey =
        (key === "deviceCode" || key === "userCode") && (applicationData || jwtPayload)
          ? key
          : (opaqueAliases[key] ?? key);

      if (opaqueKeys.has(opaqueKey)) {
        if (opaqueKey === "token" && a === "" && b === "" && emptyServerTokenInputs.has(path)) {
          return;
        }
        // Pinned custom device generators accept empty/whitespace strings.
        // These are literal codes, never aliases for nonempty credentials.
        if (
          (opaqueKey === "device_code" || opaqueKey === "user_code") &&
          (!a.trim() || !b.trim())
        ) {
          if (a !== b) fail(path, "literal empty device code differs");
          return;
        }
        identity(a, b, path, opaqueKey);
        return;
      }

      if (
        key.endsWith("At") ||
        key === "lastRequest" ||
        key === "banExpires" ||
        scimMetadataDates.has(path)
      ) {
        if (owners.some((owner) => invalidPhysicalDates.has(dateKey(owner, key, a, b)))) {
          fail(path, "physical row timestamp shape or provenance differs");
          return;
        }

        if (approvedDate(owners, key, a, b)) {
          return;
        }

        if (owners.some((owner) => invalidLifetimes.has(dateKey(owner, key, a, b)))) {
          fail(path, "session lifetime differs from its observed issuance clock");
          return;
        }

        const at = Date.parse(a);
        const bt = Date.parse(b);

        if (
          !/^(?:\d{4}|[+-]\d{6})-\d\d-\d\dT/.test(a) ||
          !/^(?:\d{4}|[+-]\d{6})-\d\d-\d\dT/.test(b) ||
          !Number.isFinite(at) ||
          !Number.isFinite(bt)
        ) {
          fail(path, "invalid timestamp");
        } else if (
          at !== bt &&
          Math.abs(at - context.leftStartedAt - (bt - context.rightStartedAt)) > 1500
        ) {
          fail(path, `timestamp or lifetime differs: ${a} vs ${b}`);
        }

        return;
      }

      if (
        key === "host" &&
        path.endsWith(".headers.host") &&
        a === new URL(context.leftBaseURL).host &&
        b === new URL(context.rightBaseURL).host
      ) {
        return;
      }

      if (key === "hash" && urlQueryContext === "url" && a.startsWith("#") && b.startsWith("#")) {
        const left = new URLSearchParams(a.slice(1));
        const right = new URLSearchParams(b.slice(1));
        if (
          left.has("error") &&
          left.has("error_description") &&
          right.has("error") &&
          right.has("error_description")
        ) {
          const aa = [...left];
          const bb = [...right];
          if (aa.length !== bb.length) {
            fail(path, "OAuth error fragment parameter count differs");
            return;
          }
          for (const [index, [name, value]] of aa.entries()) {
            const [otherName, otherValue] = bb[index]!;
            const parameterPath = `${path}.${name}.${index}`;
            if (name !== otherName) {
              fail(parameterPath, "OAuth error fragment parameter name or order differs");
            } else if (name === "iss") {
              visit(value, otherValue, parameterPath, "issuer");
            } else if (value !== otherValue) {
              fail(parameterPath, "literal OAuth error fragment parameter differs");
            }
          }
          return;
        }
      }

      if (
        urlKeys.has(key) ||
        (key === "content-location" &&
          /\/scim\/v2\/(?:Groups|Users)\//.test(a) &&
          /\/scim\/v2\/(?:Groups|Users)\//.test(b)) ||
        (key === "$ref" &&
          /\.members\.\d+\.\$ref$/.test(path) &&
          /^https?:\/\//.test(a) &&
          /^https?:\/\//.test(b)) ||
        (urlQueryContext === "query" &&
          key === "iss" &&
          /^https?:\/\//.test(a) &&
          /^https?:\/\//.test(b)) ||
        (key === "issuer" && /^https?:\/\//.test(a) && /^https?:\/\//.test(b)) ||
        key.endsWith("URL") ||
        key.endsWith("Url") ||
        key === "redirect_uri" ||
        key === "post_logout_redirect_uri"
      ) {
        const ap = urlParts(a, context.leftBaseURL, context.leftOAuthURL);
        const bp = urlParts(b, context.rightBaseURL, context.rightOAuthURL);

        if (!ap || !bp) {
          fail(path, "invalid URL");
          return;
        }

        const leftSigned = new URL(a, context.leftBaseURL);
        const rightSigned = new URL(b, context.rightBaseURL);
        if (leftSigned.searchParams.has("ba_param") || rightSigned.searchParams.has("ba_param")) {
          const index = /^traces\.(\d+)\.responseBody(?:\.|$)/.exec(path)?.[1];
          const normalize = (
            url: URL,
            parts: ReturnType<typeof urlParts>,
            side: "left" | "right",
          ) => {
            if (!parts || !record(parts.query)) return false;
            const params = url.searchParams;
            const names = [...new Set([...params.keys()].filter((name) => name !== "sig"))].sort();
            const declared = params.getAll("ba_param");
            const iat = Number(params.get("ba_iat"));
            const exp = Number(params.get("exp"));
            const window =
              index === undefined
                ? undefined
                : (side === "left" ? context.leftRequestWindows : context.rightRequestWindows)?.[
                    Number(index)
                  ];
            const start =
              window?.startedAt ??
              (side === "left" ? context.leftStartedAt : context.rightStartedAt);
            const end =
              window?.finishedAt ??
              (side === "left" ? context.leftFinishedAt : context.rightFinishedAt) ??
              start;
            const secret = context.sessionCookieSecret;
            if (
              !secret ||
              params.getAll("sig").length !== 1 ||
              params.getAll("ba_iat").length !== 1 ||
              params.getAll("exp").length !== 1 ||
              !Number.isInteger(iat) ||
              iat < start ||
              iat > end ||
              !Number.isFinite(exp) ||
              JSON.stringify(declared) !== JSON.stringify(names)
            ) {
              return false;
            }
            const canonical = new URLSearchParams(
              [...params]
                .filter(([name]) => name !== "sig")
                .sort(([a, av], [b, bv]) =>
                  a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0,
                ),
            );
            if (
              params.get("sig") !==
              createHmac("sha256", secret).update(canonical.toString()).digest("base64")
            ) {
              return false;
            }
            parts.query.ba_iat = ["<bounded-provider-issue-time>"];
            parts.query.exp = [`lifetime:${exp - Math.floor(iat / 1000)}`];
            parts.query.sig = ["<verified-provider-signature>"];
            return true;
          };
          if (!normalize(leftSigned, ap, "left") || !normalize(rightSigned, bp, "right")) {
            fail(
              path,
              "OAuth query lacks its complete provider signature, parameter declaration, or issue window",
            );
            return;
          }
        }

        const adminPath = /^\/(?:api\/auth|__test\/profiles\/[^/]+\/api\/auth)\/admin\/list-users$/;
        const observedAdminUrl =
          ap.origin === "<server>" &&
          bp.origin === "<server>" &&
          typeof ap.pathname === "string" &&
          typeof bp.pathname === "string" &&
          adminPath.test(ap.pathname) &&
          adminPath.test(bp.pathname);
        const proxyPath =
          /^\/(?:api\/auth|__test\/profiles\/[^/]+\/api\/auth)\/callback\/([^/]+)\/oauth-proxy$/;
        const leftProvider =
          ap.origin === "<server>" && typeof ap.pathname === "string"
            ? proxyPath.exec(ap.pathname)?.[1]
            : undefined;
        const rightProvider =
          bp.origin === "<server>" && typeof bp.pathname === "string"
            ? proxyPath.exec(bp.pathname)?.[1]
            : undefined;
        const legacyPath =
          /^\/(?:api\/auth|__test\/profiles\/[^/]+\/api\/auth)\/oauth-proxy-callback$/;
        const leftLegacy =
          ap.origin === "<server>" &&
          typeof ap.pathname === "string" &&
          legacyPath.test(ap.pathname);
        const rightLegacy =
          bp.origin === "<server>" &&
          typeof bp.pathname === "string" &&
          legacyPath.test(bp.pathname);
        const providers =
          (leftProvider || leftLegacy) && (rightProvider || rightLegacy)
            ? ([leftProvider, rightProvider] as const)
            : undefined;
        visit(
          ap,
          bp,
          path,
          "",
          false,
          false,
          false,
          false,
          "url",
          observedAdminUrl,
          false,
          providers,
        );
        return;
      }
    }

    if (Array.isArray(a) && Array.isArray(b)) {
      if (a.length !== b.length) {
        fail(path, "array length differs");
      }
      a.forEach((child, index) =>
        visit(
          child,
          b[index],
          `${path ? `${path}.` : ""}${index}`,
          key,
          false,
          applicationData || jwtPayload,
          false,
          false,
          urlQueryContext,
          adminFilterUrl,
          compactCache,
          proxyProviders,
          false,
          [],
          literalClaims,
        ),
      );
      return;
    }

    if (record(a) && record(b)) {
      if (key === "oauthProxyProfile") {
        if (
          applicationData ||
          traceShape(path) ||
          /(?:^|\.)applicationData(?:\.|$)/.test(path) ||
          !authenticatedProxyProfile(a) ||
          !authenticatedProxyProfile(b)
        ) {
          if (stableJSON(a) !== stableJSON(b)) {
            fail(path, "unverified or application OAuth proxy profile differs literally");
          }
          return;
        }
        const version = (token: unknown) =>
          typeof token === "string" ? (/^\$ba\$([^$]+)\$/.exec(token)?.[1] ?? "legacy") : undefined;
        if (version(a.token) !== version(b.token)) {
          fail(`${path}.token`, "OAuth proxy encrypted envelope version differs");
        }

        const providerAccountMatches = (payload: unknown) =>
          record(payload) &&
          record(payload.account) &&
          record(payload.userInfo) &&
          typeof payload.account.accountId === "string" &&
          typeof payload.userInfo.id === "string"
            ? payload.account.accountId === payload.userInfo.id
            : undefined;

        if (providerAccountMatches(a.payload) !== providerAccountMatches(b.payload)) {
          fail(path, "OAuth proxy provider account identity relationship differs");
        }

        identity(String(a.token), String(b.token), `${path}.token`, "token");
        visit(
          a.payload,
          b.payload,
          `${path}.payload`,
          "",
          false,
          false,
          false,
          false,
          undefined,
          false,
          false,
          undefined,
          true,
        );
        return;
      }

      if (key === "compactSessionCache") {
        if (applicationData || traceShape(path) || /(?:^|\.)applicationData(?:\.|$)/.test(path)) {
          if (stableJSON(a) !== stableJSON(b)) {
            fail(path, "application compact-cache-shaped data differs literally");
          }
          return;
        }

        if (
          !authenticatedCompactCache(a, context.leftStartedAt, context.leftFinishedAt) ||
          !authenticatedCompactCache(b, context.rightStartedAt, context.rightFinishedAt)
        ) {
          if (stableJSON(a) !== stableJSON(b)) {
            fail(path, "unverified compact cache observation differs literally");
          }
          return;
        }

        if (Object.hasOwn(a, "rawCookies") !== Object.hasOwn(b, "rawCookies")) {
          fail(`${path}.rawCookies`, "raw compact cookie presence differs");
        }

        visit(
          compactCookieHeaders(a),
          compactCookieHeaders(b),
          `${path}.rawCookies`,
          "",
          false,
          false,
          false,
          false,
          undefined,
          false,
          false,
        );
        const leftEnvelope = a.envelope as Record<string, unknown>;
        const rightEnvelope = b.envelope as Record<string, unknown>;
        const leftPayload = leftEnvelope.session as Record<string, unknown>;
        const rightPayload = rightEnvelope.session as Record<string, unknown>;

        if (!Object.is(a.effectiveMaxAgeSeconds, b.effectiveMaxAgeSeconds)) {
          fail(path, "compact cache effective lifetime differs");
        }

        identity(String(a.token), String(b.token), `${path}.token`, "token");
        cacheClock(Number(a.observedAt), Number(b.observedAt), `${path}.observedAt`);
        visit(
          leftEnvelope.expiresAt,
          rightEnvelope.expiresAt,
          `${path}.envelope.expiresAt`,
          "expiresAt",
          false,
          false,
          false,
          false,
          undefined,
          false,
          true,
        );
        visit(
          leftPayload,
          rightPayload,
          `${path}.envelope.session`,
          "",
          false,
          false,
          false,
          false,
          undefined,
          false,
          true,
        );
        visit(
          a.decoded,
          b.decoded,
          `${path}.decoded`,
          "",
          false,
          false,
          false,
          false,
          undefined,
          false,
          true,
        );
        return;
      }

      if (key === "managedAccountCookie" && !applicationData && !traceShape(path)) {
        if (
          !authenticatedManagedAccountCookie(a, context.managedAccountCookieProfiles) ||
          !authenticatedManagedAccountCookie(b, context.managedAccountCookieProfiles) ||
          a.authPath !== b.authPath
        ) {
          fail(
            path,
            "managed account-cookie authentication, version, plaintext or physical row relationship differs",
          );
          return;
        }
        if (
          !managedAccountCookieReceipt(
            a,
            context.leftRequestWindows,
            context.managedAccountCookieProfiles?.[a.authPath],
          ) ||
          !managedAccountCookieReceipt(
            b,
            context.rightRequestWindows,
            context.managedAccountCookieProfiles?.[b.authPath],
          )
        ) {
          fail(
            path,
            "managed account-cookie lacks actual issuance, physical read or valid snapshot chronology",
          );
          return;
        }
        for (const field of ["accessToken", "refreshToken"]) {
          identity(
            String(a.payload[field]),
            String(b.payload[field]),
            `${path}.payload.${field}`,
            "token",
          );
        }
        identity(String(a.token), String(b.token), `${path}.token`, "token");
        visit(a.authPath, b.authPath, `${path}.authPath`, "authPath");
        visit(a.header, b.header, `${path}.header`, "", false, false, true);
        const credentialsCompared = (value: Record<string, unknown>) => ({
          ...value,
          accessToken: null,
          refreshToken: null,
        });
        visit(
          credentialsCompared(a.payload),
          credentialsCompared(b.payload),
          `${path}.payload`,
          "",
          true,
          false,
          false,
          true,
        );
        visit(
          credentialsCompared(a.account),
          credentialsCompared(b.account),
          `${path}.account`,
          "",
          false,
          false,
          false,
          true,
        );
        return;
      }

      if (key === "sessionCache" && !applicationData && !traceShape(path)) {
        if (
          !authenticatedSessionCache(a, context.leftStartedAt, context.leftFinishedAt) ||
          !authenticatedSessionCache(b, context.rightStartedAt, context.rightFinishedAt)
        ) {
          fail(path, "session-cache authentication or provenance differs");
          return;
        }
        if (a.strategy !== b.strategy) fail(path, "session-cache strategy differs");
        if (a.authPath !== b.authPath) {
          fail(`${path}.authPath`, "session-cache issuer path differs");
        }
        identity(String(a.token), String(b.token), `${path}.token`, "token");
        visit(compactCookieHeaders(a), compactCookieHeaders(b), `${path}.rawCookies`, "");
        visit(a.header, b.header, `${path}.header`, "", false, false, true);
        const compareClaims = (
          left: Record<string, unknown>,
          right: Record<string, unknown>,
          target: string,
        ) => {
          for (const child of [...new Set([...Object.keys(left), ...Object.keys(right)])].sort()) {
            if (!Object.hasOwn(left, child) || !Object.hasOwn(right, child)) {
              fail(`${target}.${child}`, "claim presence differs");
              continue;
            }
            if (
              child === "updatedAt" &&
              typeof left[child] === "number" &&
              typeof right[child] === "number"
            ) {
              cacheClock(left[child] as number, right[child] as number, `${target}.${child}`);
            } else if (["iat", "exp"].includes(child)) {
              clock(Number(left[child]), Number(right[child]), `${target}.${child}`);
            } else if (child === "jti") {
              identity(
                String(left[child]),
                String(right[child]),
                `${target}.${child}`,
                "encrypted-jwt-id",
              );
            } else {
              visit(
                left[child],
                right[child],
                `${target}.${child}`,
                child === "iss"
                  ? "issuerURL"
                  : child === "sid"
                    ? "token"
                    : child === "sub"
                      ? "userId"
                      : child,
              );
            }
          }
        };
        compareClaims(
          a.payload as Record<string, unknown>,
          b.payload as Record<string, unknown>,
          `${path}.payload`,
        );
        compareClaims(
          a.decoded as Record<string, unknown>,
          b.decoded as Record<string, unknown>,
          `${path}.decoded`,
        );
        if (Object.hasOwn(a, "jwks") !== Object.hasOwn(b, "jwks")) {
          fail(path, "JWKS presence differs");
        } else if (a.jwks) visit(a.jwks, b.jwks, `${path}.jwks`, "");
        return;
      }
      if (key === "accountCookie" && !applicationData && !traceShape(path)) {
        if (!encryptedAccountCookie(a) || !encryptedAccountCookie(b)) {
          fail(path, "authenticated encrypted account-cookie envelope differs");
          return;
        }

        rememberEncryptedClaims(a, leftEncryptedClaims, path);
        rememberEncryptedClaims(b, rightEncryptedClaims, path);
        identity(String(a.token), String(b.token), `${path}.token`, "token");

        // The same configured secret gives the same key thumbprint. Protected
        // encryption headers retain their complete literal values and presence.
        if (stableJSON(a.header) !== stableJSON(b.header)) {
          fail(`${path}.header`, "protected encrypted cookie header differs");
        }

        visit(a.payload, b.payload, `${path}.payload`, "", true, false, false, true);
        return;
      }

      const oneTimeRow =
        typeof a.identifier === "string" &&
        typeof b.identifier === "string" &&
        a.identifier.startsWith("one-time-token:") &&
        b.identifier.startsWith("one-time-token:") &&
        ["id", "expiresAt", "createdAt", "updatedAt"].every(
          (field) => Object.hasOwn(a, field) && Object.hasOwn(b, field),
        );
      const rotationClaims =
        rotationActor === "secret-rotation-decryptJwe" &&
        typeof a.iat === "number" &&
        typeof b.iat === "number" &&
        typeof a.exp === "number" &&
        typeof b.exp === "number";
      const jwtClaims =
        !applicationData &&
        typeof a.exp === "number" &&
        typeof b.exp === "number" &&
        (jwtPayload || rotationClaims || ("iss" in a && "iss" in b && "aud" in a && "aud" in b));
      const inApplicationData =
        applicationData ||
        jwtPayload ||
        jwtClaims ||
        key === "metadata" ||
        key === "additionalFields";
      const childClaims =
        literalClaims ||
        (!encryptedClaims && (jwtPayload || jwtClaims || claimObject(a) || claimObject(b)));
      const computedLifetime =
        !inApplicationData && !traceShape(path) && sessionLifetime(a, b, path);
      const apiKey = !inApplicationData && !traceShape(path) && apiKeyRow(a) && apiKeyRow(b);
      const sqliteApiKey = apiKey && (storedApiKeyReceipt(a) || storedApiKeyReceipt(b));
      const issuedLeft =
        !sqliteApiKey && typeof a.key === "string"
          ? a.key
          : typeof a.id === "string"
            ? leftApiKeys.get(a.id)
            : undefined;
      const issuedRight =
        !sqliteApiKey && typeof b.key === "string"
          ? b.key
          : typeof b.id === "string"
            ? rightApiKeys.get(b.id)
            : undefined;
      // User claims retain literal key-shaped content; only public key material carries key entropy.
      const jwk =
        !inApplicationData &&
        typeof a.kty === "string" &&
        typeof b.kty === "string" &&
        ["EC", "OKP", "RSA"].includes(a.kty) &&
        ["EC", "OKP", "RSA"].includes(b.kty);
      const inClock = (date: unknown, start: number, end: number | undefined) =>
        typeof date === "number" &&
        Number.isInteger(date) &&
        date >= Math.floor(start / 1000) - 1 &&
        date <= Math.ceil((end ?? start) / 1000) + 1;
      const runtimeDates =
        jwtClaims &&
        ((inClock(a.iat, context.leftStartedAt, context.leftFinishedAt) &&
          inClock(b.iat, context.rightStartedAt, context.rightFinishedAt)) ||
          // The trusted server API omits iat when signing default expiry claims.
          (!("iat" in a) &&
            !("iat" in b) &&
            [60, 900].some(
              (lifetime) =>
                typeof a.exp === "number" &&
                typeof b.exp === "number" &&
                inClock(a.exp - lifetime, context.leftStartedAt, context.leftFinishedAt) &&
                inClock(b.exp - lifetime, context.rightStartedAt, context.rightFinishedAt),
            )));
      const remoteDefaultExpiry =
        remoteJwtDefaultCopy(a, leftRemoteJwt, path) &&
        remoteJwtDefaultCopy(b, rightRemoteJwt, path);
      const keyringDefaultExpiry =
        jwtClaims &&
        path.startsWith("observation.") &&
        keyringClaimReceipts.some(
          (receipt) => receipt.left === stableJSON(a) && receipt.right === stableJSON(b),
        );

      if (
        jwtClaims &&
        typeof a.exp === "number" &&
        typeof b.exp === "number" &&
        typeof a.iat === "number" &&
        typeof b.iat === "number" &&
        a.exp - a.iat !== b.exp - b.iat
      ) {
        fail(path, "JWT lifetime differs");
      }

      const cookieMapIndex =
        exactTraceCookies && /^traces\.(\d+)\.responseCookies$/.exec(path)?.[1];
      const beforeObjectComparison = differences.length;
      for (const childKey of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
        const childPath = path ? `${path}.${childKey}` : childKey;
        if (!Object.hasOwn(a, childKey) || !Object.hasOwn(b, childKey)) {
          fail(childPath, "field presence differs");
        } else if (
          childKey === "authTime" &&
          a.type === "authorization_code" &&
          b.type === "authorization_code"
        ) {
          const leftSession =
            typeof a.sessionId === "string"
              ? leftAuthorizationSessions.get(a.sessionId)
              : undefined;
          const rightSession =
            typeof b.sessionId === "string"
              ? rightAuthorizationSessions.get(b.sessionId)
              : undefined;
          if (
            !leftSession ||
            !rightSession ||
            leftSession.userId !== a.userId ||
            rightSession.userId !== b.userId ||
            leftSession.createdAt !== a.authTime ||
            rightSession.createdAt !== b.authTime
          ) {
            fail(childPath, "authorization time lacks its observed session and owner");
          }
        } else if (proxyPayload && ["userInfo", "profile"].includes(childKey)) {
          if (stableJSON(a[childKey]) !== stableJSON(b[childKey])) {
            fail(childPath, "OAuth proxy provider JSON differs literally");
          }
        } else if (computedLifetime && childKey === "expires_in") {
          continue;
        } else if (
          computedLifetime &&
          childKey === "access_token" &&
          typeof a.access_token === "string" &&
          typeof b.access_token === "string"
        ) {
          identity(a.access_token, b.access_token, childPath, "token");
        } else if (
          oneTimeRow &&
          childKey === "value" &&
          typeof a.value === "string" &&
          typeof b.value === "string"
        ) {
          if (!leftSessions.has(a.value) || !rightSessions.has(b.value)) {
            fail(childPath, "one-time-token value is not an observed persisted session token");
          } else {
            identity(a.value, b.value, childPath, "token");
          }
        } else if (
          childKey === "kid" &&
          !inApplicationData &&
          (jwk || (typeof a.alg === "string" && typeof b.alg === "string")) &&
          typeof a.kid === "string" &&
          typeof b.kid === "string"
        ) {
          // A provider may use the literal empty selector in a protected header.
          // Public key IDs and every nonempty selector still use the bijection.
          if (jwtHeader && !jwk && (a.kid === "" || b.kid === "")) {
            visit(a.kid, b.kid, childPath, childKey);
          } else {
            identity(a.kid, b.kid, childPath, "entity");
          }
        } else if (childKey === "jti" && (encryptedClaims || rotationClaims)) {
          const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
          if (
            typeof a.jti !== "string" ||
            typeof b.jti !== "string" ||
            !uuid.test(a.jti) ||
            !uuid.test(b.jti)
          ) {
            fail(childPath, "encrypted JWT identifier is not a generated UUID");
          } else {
            identity(a.jti, b.jti, childPath, "encrypted-jwt-id");
          }
        } else if (
          childKey === "sub" &&
          jwtClaims &&
          typeof a.sub === "string" &&
          typeof b.sub === "string" &&
          (leftEntities.has(a.sub) || rightEntities.has(b.sub))
        ) {
          identity(a.sub, b.sub, childPath, "entity");
        } else if (
          verifiedEmailClaimPaths.has(path) &&
          (childKey === "iat" || childKey === "exp")
        ) {
          continue;
        } else if ((remoteDefaultExpiry || keyringDefaultExpiry) && childKey === "exp") {
          continue;
        } else if (
          runtimeDates &&
          ["iat", "exp"].includes(childKey) &&
          typeof a[childKey] === "number" &&
          typeof b[childKey] === "number"
        ) {
          clock(a[childKey], b[childKey], childPath);
        } else if (jwtClaims && ["iss", "aud"].includes(childKey)) {
          visit(
            a[childKey],
            b[childKey],
            childPath,
            childKey === "iss" ? "issuerURL" : "audienceURL",
          );
        } else if (
          jwk &&
          ["x", "y", "n"].includes(childKey) &&
          typeof a[childKey] === "string" &&
          typeof b[childKey] === "string"
        ) {
          const leftMaterial = a[childKey];
          const rightMaterial = b[childKey];

          if (
            !/^[A-Za-z0-9_-]+$/.test(leftMaterial) ||
            !/^[A-Za-z0-9_-]+$/.test(rightMaterial) ||
            Buffer.from(leftMaterial, "base64url").length !==
              Buffer.from(rightMaterial, "base64url").length
          ) {
            fail(childPath, "JWK key encoding or size differs");
          }

          identity(leftMaterial, rightMaterial, childPath, `jwk:${childKey}`);
        } else if (
          childKey === "key" &&
          applicationApiKeyLookups.has(a) &&
          applicationApiKeyLookups.has(b)
        ) {
          identity(String(a.key), String(b.key), childPath, "api-key-storage");
        } else if (sqliteApiKey && childKey === "startHex") {
          const leftStorage = sqliteStorage(a, leftSqliteApiKeys);
          const rightStorage = sqliteStorage(b, rightSqliteApiKeys);
          if (!leftStorage || !rightStorage || leftStorage.units !== rightStorage.units) {
            fail(childPath, "SQLite API-key stored-prefix relationship differs");
          }
        } else if (sqliteApiKey && childKey === "key") {
          const leftStorage = sqliteStorage(a, leftSqliteApiKeys);
          const rightStorage = sqliteStorage(b, rightSqliteApiKeys);
          if (
            !leftStorage ||
            !rightStorage ||
            issuedLeft === undefined ||
            issuedRight === undefined
          ) {
            fail(childPath, "SQLite API-key lacks independently validated issuance and storage");
          } else {
            if (leftStorage.mode !== rightStorage.mode) {
              fail(childPath, "SQLite API-key plaintext-versus-hashed storage differs");
            }
            identity(issuedLeft, issuedRight, childPath, "api-key");
          }
        } else if (
          apiKey &&
          childKey === "key" &&
          typeof a.key === "string" &&
          typeof b.key === "string"
        ) {
          if (a.key.length !== b.key.length) {
            fail(childPath, "API key length differs");
          }
          // Application generators own the full key and need not prepend prefix.
          // Retain the relationship observed in the source, including its absence.
          if (
            typeof a.prefix !== typeof b.prefix ||
            (typeof a.prefix === "string" &&
              typeof b.prefix === "string" &&
              a.key.startsWith(a.prefix) !== b.key.startsWith(b.prefix))
          ) {
            fail(childPath, "API key prefix relationship differs");
          }
          identity(a.key, b.key, childPath, "api-key");
        } else if (
          apiKey &&
          childKey === "start" &&
          typeof a.start === "string" &&
          typeof b.start === "string" &&
          (issuedLeft !== undefined || issuedRight !== undefined)
        ) {
          if (
            a.start.length !== b.start.length &&
            (!leftSqliteApiKeys.has(String(a.id)) || !rightSqliteApiKeys.has(String(b.id)))
          ) {
            fail(childPath, "API key stored-prefix length differs");
          }
          if (issuedLeft === undefined || issuedRight === undefined) {
            fail(childPath, "API key stored-prefix lacks observed issuance");
          } else {
            const leftUnits = observedPrefixUnits(a, issuedLeft, leftSqliteApiKeys);
            const rightUnits = observedPrefixUnits(b, issuedRight, rightSqliteApiKeys);

            if (leftUnits === undefined || rightUnits === undefined || leftUnits !== rightUnits) {
              fail(childPath, "API key stored-prefix relationship differs");
            }

            identity(issuedLeft, issuedRight, childPath, "api-key");
          }
        } else if (
          adminFilterUrl &&
          urlQueryContext === "query" &&
          childKey === "filterValue" &&
          Array.isArray(a.filterField) &&
          a.filterField.length === 1 &&
          (a.filterField[0] === "id" || a.filterField[0] === "_id") &&
          Array.isArray(b.filterField) &&
          b.filterField.length === 1 &&
          b.filterField[0] === a.filterField[0] &&
          Array.isArray(a.filterValue) &&
          a.filterValue.every((value) => typeof value === "string" && leftEntities.has(value)) &&
          Array.isArray(b.filterValue) &&
          b.filterValue.every((value) => typeof value === "string" && rightEntities.has(value))
        ) {
          // Only complete independently observed IDs in this real ID selector
          // use the existing graph. Arity, order, duplicates and URL fields stay.
          visit(a.filterValue, b.filterValue, childPath, "id", false, false, false, false, "query");
        } else {
          visit(
            a[childKey],
            b[childKey],
            childPath,
            childKey === "accountId" &&
              typeof a.providerId === "string" &&
              a.providerId !== "credential" &&
              !("accessToken" in a) &&
              !("refreshToken" in a)
              ? "providerAccount"
              : childKey,
            false,
            inApplicationData,
            false,
            false,
            urlQueryContext === "query" || (urlQueryContext === "url" && childKey === "query")
              ? "query"
              : urlQueryContext === "url" && childKey === "hash"
                ? "url"
                : undefined,
            adminFilterUrl,
            compactCache,
            proxyProviders,
            proxyPayload && childKey === "timestamp",
            dateOwners(a, b),
            childClaims,
          );
        }
      }

      if (exactTraceHeader && differences.length === beforeObjectComparison) {
        const index = /^traces\.(\d+)\.responseHeaders$/.exec(path)?.[1];
        if (index !== undefined) {
          // The object comparison checked presence before visiting the URL values.
          for (const header of ["location", "content-location"]) {
            const left = a[header];
            const right = b[header];
            if (
              Object.hasOwn(a, header) &&
              Object.hasOwn(b, header) &&
              typeof left === "string" &&
              typeof right === "string"
            ) {
              exactTraceHeader(Number(index), header, left, right, true);
            }
          }
        }
      }
      if (
        exactTraceCookies &&
        cookieMapIndex !== undefined &&
        differences.length === beforeObjectComparison
      ) {
        exactTraceCookies(
          Number(cookieMapIndex),
          a,
          b,
          (scope) => literalCookieHttpOnly?.has(`${path}.${scope}.httpOnly`) === true,
        );
      }
      return;
    }

    if (!Object.is(a, b)) {
      fail(path, "value or type differs");
    } else if (
      literalCookieHttpOnly &&
      a === true &&
      b === true &&
      key === "httpOnly" &&
      /^traces\.\d+\.responseCookies\./.test(path)
    ) {
      literalCookieHttpOnly.add(path);
    } else if (exactTraceStatus && typeof a === "number" && typeof b === "number") {
      const index = /^traces\.(\d+)\.responseStatus$/.exec(path)?.[1];
      if (index !== undefined) exactTraceStatus(Number(index), a, b);
    } else if (exactTraceHeader && typeof a === "string" && typeof b === "string") {
      const match = /^traces\.(\d+)\.responseHeaders\.(.+)$/.exec(path);
      if (match?.[2] === key && key !== "location" && key !== "content-location") {
        exactTraceHeader(Number(match[1]), key, a, b);
      }
    }
  }

  visit(normalizedLeft, normalizedRight, "", "");
  return differences;
}
