import {
  computeDiscoveryUrl,
  discoverOIDCConfig,
  DiscoveryError,
  type DiscoverOIDCConfigParams,
  fetchDiscoveryDocument,
  needsRuntimeDiscovery,
  normalizeDiscoveryUrls,
  normalizeUrl,
  type OIDCDiscoveryDocument,
  selectTokenEndpointAuthMethod,
  validateDiscoveryDocument,
  validateDiscoveryUrl,
} from "@better-auth/sso";

export { DiscoveryError };

export type DiscoveryProbe =
  | { operation: "compute"; issuer: string }
  | { operation: "normalize"; field: string; endpoint: string; issuer: string }
  | { operation: "needs"; config?: Parameters<typeof needsRuntimeDiscovery>[0] }
  | {
      operation: "select";
      document: OIDCDiscoveryDocument;
      existing?: Parameters<typeof selectTokenEndpointAuthMethod>[1];
    }
  | { operation: "validate-url"; endpoint: string; trusted: boolean }
  | {
      operation: "normalize-document";
      document: OIDCDiscoveryDocument;
      issuer: string;
      denied: string[];
    }
  | { operation: "validate"; document: OIDCDiscoveryDocument; issuer: string };

export type DiscoveryObservation =
  | string
  | boolean
  | null
  | { document: OIDCDiscoveryDocument }
  | { error: Pick<DiscoveryError, "code" | "message" | "details"> };

export function observeDiscoveryUtility(probe: DiscoveryProbe): DiscoveryObservation {
  try {
    switch (probe.operation) {
      case "compute":
        return computeDiscoveryUrl(probe.issuer);
      case "normalize":
        return normalizeUrl(probe.field, probe.endpoint, probe.issuer);
      case "needs":
        return needsRuntimeDiscovery(probe.config);
      case "select":
        return selectTokenEndpointAuthMethod(probe.document, probe.existing);
      case "validate-url":
        validateDiscoveryUrl(probe.endpoint, () => probe.trusted);
        return null;
      case "normalize-document":
        return {
          document: normalizeDiscoveryUrls(
            probe.document,
            probe.issuer,
            (url) => !probe.denied.includes(url),
          ),
        };
      case "validate":
        validateDiscoveryDocument(probe.document, probe.issuer);
        return null;
    }
  } catch (error) {
    if (!(error instanceof DiscoveryError)) throw error;
    return { error: { code: error.code, message: error.message, details: error.details } };
  }
}

export function hydrateDiscoveryUtility(
  input: Omit<DiscoverOIDCConfigParams, "isTrustedOrigin">,
  trustedOrigin: string,
) {
  return discoverOIDCConfig({
    ...input,
    isTrustedOrigin: (url) => new URL(url).origin === trustedOrigin,
  });
}

export async function fetchDiscoveryDiagnostic(endpoint: string, trustedOrigin: string) {
  try {
    return await fetchDiscoveryDocument(
      endpoint,
      10000,
      (url) => new URL(url).origin === trustedOrigin,
    );
  } catch (error) {
    if (!(error instanceof DiscoveryError)) throw error;
    return { error: { code: error.code, message: error.message, details: error.details } };
  }
}
