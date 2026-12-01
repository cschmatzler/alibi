import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import { i18nClient } from "../../../../reference-server/fixtures/i18n-client";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

compatScenario("the published i18n client receives localized credential errors", async (ctx) => {
  const plugin = i18nClient();
  expect(plugin).toEqual({ id: "i18n", version: "1.7.29", $InferServerPlugin: {} });

  const profile = "i18n";
  const visitor = ctx.actor("published-i18n-client", profile);
  const credentials = { email: ctx.uniqueEmail("absent"), password: "wrong-password" };
  const observations = [];
  for (const [language, message] of [
    ["fr", "Email ou mot de passe invalide"],
    ["de", "Ungültige E-Mail-Adresse oder Passwort"],
  ] as const) {
    const expected = {
      code: "INVALID_EMAIL_OR_PASSWORD",
      message,
      originalMessage: "Invalid email or password",
    };
    const client = createAuthClient({
      baseURL: `${ctx.baseURL}${authProfilePath(profile)}`,
      plugins: [plugin],
      fetchOptions: {
        customFetchImpl: async (input, init) => {
          const response = await visitor.fetch(input, init);
          expect(response.status).toBe(401);
          expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
          const sdkResponse = response.clone();
          await assertExactJsonModel(expected, async () => response);
          return sdkResponse;
        },
      },
    });
    const result = await client.signIn.email({
      ...credentials,
      fetchOptions: { headers: { "accept-language": language } },
    });
    expect(result.data).toBeNull();
    expect(result.error).toMatchObject({ ...expected, status: 401 });
    observations.push(result.error);
  }
  return observations;
});
