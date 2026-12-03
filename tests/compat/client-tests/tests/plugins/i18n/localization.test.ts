import { expect } from "vitest";

import {
  assertExactJsonModel,
  assertExactJsonResponses,
} from "../../../support/assurance/exact-json";
import { exactFixtureSession, exactFixtureSignup } from "../../../support/fixture-auth-response";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

const credentialError = {
  code: "INVALID_EMAIL_OR_PASSWORD",
  message: "Invalid email or password",
};
const translation = (message: string) => ({
  ...credentialError,
  message,
  originalMessage: credentialError.message,
});
const english = translation(credentialError.message);
const german = translation("Ungültige E-Mail-Adresse oder Passwort");
const french = translation("Email ou mot de passe invalide");

compatScenario("i18n detects locales and preserves the original coded error", async (ctx) => {
  const profile = "i18n";
  const auth = authProfilePath(profile);
  const email = ctx.uniqueEmail("translated-errors");
  const owner = ctx.actor("owner", profile);
  const visitor = ctx.actor("visitor", profile);
  const signup = await owner.client.signUp.email({
    email,
    name: "fr",
    password: "password123",
    fetchOptions: exactFixtureSignup(ctx, email, "full"),
  });
  expect(signup.error).toBeNull();
  expect(signup.data?.user?.name).toBe("fr");

  const errorResponse = (
    actor: typeof owner,
    path: string,
    status: number,
    headers: Record<string, string>,
    body: Record<string, string>,
    expected: Record<string, string>,
  ) =>
    assertExactJsonModel(expected, async () => {
      const response = await actor.fetch(`${ctx.baseURL}${auth}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(body),
      });
      expect(response.status).toBe(status);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  const reject = (headers: Record<string, string>, expected: Record<string, string>) =>
    errorResponse(
      visitor,
      "/sign-in/email",
      401,
      headers,
      { email, password: "wrong-password" },
      expected,
    );
  const fallback = await reject({}, english);
  const callback = await reject({ "x-auth-language": "de" }, german);
  const emptyCallback = await reject({ "x-auth-language": "" }, english);
  const emptyCookie = await reject({ cookie: "auth-language=", "x-auth-language": "de" }, german);
  const emptyHeaderEntry = await reject({ "accept-language": ";q=1, de;q=0.5" }, german);
  const missingTranslation = await reject({ "accept-language": "qx" }, credentialError);
  const emptyTranslation = await reject({ "accept-language": "qy" }, credentialError);
  const unavailableHeader = await reject({ "accept-language": "zz" }, english);
  const regionalHeader = await reject({ "accept-language": "fr-CA, de;q=0.9" }, french);
  const cookie = await reject(
    {
      cookie: 'auth-language=de;auth-language="%66r"',
      "x-auth-language": "de",
    },
    french,
  );
  const header = await reject(
    {
      "accept-language": "en;q=0.5, fr-CA;q=0.7, de;q=0.9",
      cookie: "auth-language=fr",
    },
    german,
  );
  const malformedWeight = await reject(
    {
      "accept-language": "xx;q=.1, yy;q=.5, en;q=bad, de;q=.5, zz;q=.1, ww;q=.1",
    },
    german,
  );
  const malformedLongHeader = await reject(
    {
      "accept-language": [
        "fr;q=0",
        ...Array<string>(61).fill("zz;q=.2"),
        "zz;q=bad",
        "es;q=.2",
      ].join(", "),
    },
    translation("Correo electrónico o contraseña inválidos"),
  );
  const unlink = await errorResponse(
    owner,
    "/unlink-account",
    400,
    { "x-auth-language": "de" },
    { accountId: "unused-id" },
    {
      code: "FAILED_TO_UNLINK_LAST_ACCOUNT",
      message: "Vous ne pouvez pas dissocier votre dernier compte",
      originalMessage: "You can't unlink your last account",
    },
  );
  const uncoded = await errorResponse(
    owner,
    "/update-session",
    400,
    { "accept-language": "fr" },
    {},
    { message: "No fields to update" },
  );
  const unrecognized = ctx.actor("unsupported-session-locale", profile);
  expect(
    (
      await unrecognized.client.signUp.email({
        email: ctx.uniqueEmail("unknown-locale"),
        name: "unknown-locale",
        password: "password123",
      })
    ).error,
  ).toBeNull();
  const unknownSession = await errorResponse(
    unrecognized,
    "/unlink-account",
    400,
    { "x-auth-language": "de" },
    { accountId: "unused-id" },
    {
      code: "FAILED_TO_UNLINK_LAST_ACCOUNT",
      message: "Sie können Ihr letztes Konto nicht trennen",
      originalMessage: "You can't unlink your last account",
    },
  );
  const username = await errorResponse(
    visitor,
    "/sign-in/username",
    401,
    { "accept-language": "de" },
    { username: "missing-user", password: "" },
    {
      code: "INVALID_USERNAME_OR_PASSWORD",
      message: "Benutzername oder Passwort ungültig",
      originalMessage: "Invalid username or password",
    },
  );

  const sessionModel = await exactFixtureSession(ctx, email, "full");
  const localized = await owner.fetch(`${ctx.baseURL}${auth}/get-session`, {
    headers: { "accept-language": "de" },
  });
  await sessionModel.onResponse({ response: localized });
  const ordinary = await owner.fetch(`${ctx.baseURL}/api/auth/get-session`);
  for (const response of [localized, ordinary]) {
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("pragma")).toBe("no-cache");
  }
  const sessionBody = await assertExactJsonResponses(localized, ordinary);
  expect(sessionBody).toMatchObject({
    user: JSON.parse(JSON.stringify(signup.data?.user)),
    session: { userId: signup.data?.user?.id, token: signup.data?.token },
  });

  return {
    fallback,
    callback,
    emptyCallback,
    emptyCookie,
    emptyHeaderEntry,
    missingTranslation,
    emptyTranslation,
    unavailableHeader,
    regionalHeader,
    cookie,
    header,
    malformedWeight,
    malformedLongHeader,
    unlink,
    uncoded,
    unknownSession,
    username,
    session: ctx.snapshot(sessionBody),
    signup: ctx.snapshot(signup),
  };
});
