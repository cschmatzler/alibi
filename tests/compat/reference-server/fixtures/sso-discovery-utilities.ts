import {
  computeDiscoveryUrl,
  discoverOIDCConfig,
  type DiscoverOIDCConfigParams,
  needsRuntimeDiscovery,
  normalizeUrl,
  type OIDCDiscoveryDocument,
  selectTokenEndpointAuthMethod,
  validateDiscoveryDocument,
} from "@better-auth/sso";

export type DiscoveryProbe =
  | { operation: "compute"; issuer: string }
  | { operation: "normalize"; field: string; endpoint: string; issuer: string }
  | { operation: "needs"; config?: Parameters<typeof needsRuntimeDiscovery>[0] }
  | {
      operation: "select";
      document: OIDCDiscoveryDocument;
      existing?: Parameters<typeof selectTokenEndpointAuthMethod>[1];
    }
  | { operation: "validate"; document: OIDCDiscoveryDocument; issuer: string };

export function observeDiscoveryUtility(probe: DiscoveryProbe): string | boolean | null {
  switch (probe.operation) {
    case "compute":
      return computeDiscoveryUrl(probe.issuer);
    case "normalize":
      return normalizeUrl(probe.field, probe.endpoint, probe.issuer);
    case "needs":
      return needsRuntimeDiscovery(probe.config);
    case "select":
      return selectTokenEndpointAuthMethod(probe.document, probe.existing);
    case "validate":
      validateDiscoveryDocument(probe.document, probe.issuer);
      return null;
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
