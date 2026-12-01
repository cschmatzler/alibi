import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

function localeProbe(ctx: ScenarioContext, route: "options" | "direct", status: number) {
  const actor = ctx.actor(route);
  return (input: unknown, expected: Parameters<typeof assertExactJsonModel>[0]) =>
    assertExactJsonModel(expected, async () => {
      const response = await actor.fetch(`${ctx.baseURL}/api/auth/__test/i18n/${route}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(input),
      });
      expect(response.status).toBe(status);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
}

const code = "INVALID_EMAIL_OR_PASSWORD";
const originalMessage = "Invalid email or password";
const frenchMessage = "Courriel ou mot de passe invalide";
const englishMessage = "English override";
const french = { fr: { [code]: frenchMessage } };
const both = { en: { [code]: englishMessage }, ...french };

compatScenario(
  "i18n validates dictionaries and selects the configured default locale",
  async (ctx) => {
    const probe = localeProbe(ctx, "options", 200);
    const defaults = {
      detection: ["header"],
      localeCookie: "locale",
      userLocaleField: "locale",
    };
    const error = {
      error: "i18n plugin: translations object is empty. At least one locale must be provided.",
    };
    const implicit = { defaultLocale: "en", ...defaults };
    const withoutEnglish = await probe({ translations: french }, implicit);
    const withEnglish = await probe({ translations: both }, implicit);
    const explicit = await probe(
      { translations: french, defaultLocale: "fr" },
      { defaultLocale: "fr", ...defaults },
    );
    const unavailable = await probe(
      { translations: french, defaultLocale: "de" },
      { defaultLocale: "de", ...defaults },
    );
    const empty = await probe({ translations: {} }, error);
    const emptyWithDefault = await probe({ translations: {}, defaultLocale: "fr" }, error);
    const overrides = {
      defaultLocale: "fr",
      detection: ["callback", "cookie", "session", "header"],
      localeCookie: "language",
      userLocaleField: "languagePreference",
    };
    const custom = await probe({ translations: both, ...overrides }, overrides);
    return { withoutEnglish, withEnglish, explicit, unavailable, empty, emptyWithDefault, custom };
  },
);

compatScenario(
  "i18n applies fallbacks and requestless callbacks during server dispatch",
  async (ctx) => {
    const probe = localeProbe(ctx, "direct", 401);
    const untranslated = { code, message: originalMessage };
    const translatedFrench = { code, message: frenchMessage, originalMessage };
    const withoutEnglish = await probe({ translations: french }, untranslated);
    const withEnglish = await probe(
      { translations: both },
      { code, message: englishMessage, originalMessage },
    );
    const explicit = await probe({ translations: french, defaultLocale: "fr" }, translatedFrench);
    const unavailable = await probe({ translations: both, defaultLocale: "de" }, untranslated);
    const callback = await probe({ translations: french, callbackLocale: "fr" }, translatedFrench);
    const absentCallback = await probe(
      { translations: both, detection: ["callback"], defaultLocale: "fr" },
      translatedFrench,
    );
    const unavailableCallback = await probe(
      { translations: both, callbackLocale: "de", defaultLocale: "fr" },
      translatedFrench,
    );
    return {
      withoutEnglish,
      withEnglish,
      explicit,
      unavailable,
      callback,
      absentCallback,
      unavailableCallback,
    };
  },
);
