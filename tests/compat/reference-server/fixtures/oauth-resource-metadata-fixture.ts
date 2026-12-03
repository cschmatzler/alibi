import { BetterAuthError } from "@better-auth/core/error";
import { oauthProvider, type ResourceServerMetadata } from "@better-auth/oauth-provider";
import { oauthProviderResourceClient } from "@better-auth/oauth-provider/resource-client";
import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";

export function oauthResourceMetadataFixture(baseURL: string) {
  const actions = new Map(
    ["default", "base", "configured", "dynamic", "disabled", "empty-algorithms"].map((mode) => {
      const disabled = mode === "disabled";
      const auth = betterAuth({
        secret: "resource-metadata-fixture-secret-with-32-characters",
        baseURL:
          mode === "dynamic"
            ? { allowedHosts: ["tenant.example.com"], protocol: "https" }
            : baseURL,
        plugins: [
          ...(disabled
            ? []
            : [
                jwt({
                  jwt: {
                    issuer:
                      mode === "default"
                        ? baseURL
                        : mode === "configured"
                          ? "https://issuer.example.com/tenant/?keep=true"
                          : undefined,
                  },
                }),
              ]),
          oauthProvider({
            loginPage: "/login",
            consentPage: "/consent",
            disableJwtPlugin: disabled,
            scopes: ["openid", "profile", "email", "offline_access", "read:posts"],
            ...(mode === "configured" && { dpop: { signingAlgorithms: ["ES256"] } }),
            ...(mode === "empty-algorithms" && { dpop: { signingAlgorithms: [] } }),
          }),
        ],
      });
      return [mode, oauthProviderResourceClient(auth).getActions()] as const;
    }),
  );
  const standalone = oauthProviderResourceClient().getActions();
  return async (request: Request) => {
    const { mode, overrides, externalScopes } = (await request.json()) as {
      mode: string;
      overrides?: Partial<ResourceServerMetadata>;
      externalScopes?: string[];
    };
    try {
      const options = { externalScopes };
      const document =
        mode === "standalone"
          ? await standalone.getProtectedResourceMetadata(
              (overrides ?? {}) as Parameters<typeof standalone.getProtectedResourceMetadata>[0],
              options,
            )
          : await actions.get(mode)!.getProtectedResourceMetadata(overrides, options);
      return Response.json({ document });
    } catch (error) {
      return Response.json({
        error: (error as Error).message,
        configuration: error instanceof BetterAuthError,
      });
    }
  };
}
