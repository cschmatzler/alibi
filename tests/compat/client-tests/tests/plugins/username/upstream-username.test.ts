import { createAuthClient } from "better-auth/client";
import { usernameClient } from "better-auth/client/plugins";
import { parseSetCookieHeader } from "better-auth/cookies";
import { USERNAME_ERROR_CODES, username } from "better-auth/plugins";
import { expect } from "vitest";

import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { authProfilePath, type FixtureProfile } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const path = "packages/better-auth/src/plugins/username/username.test.ts";
const digest = "44f6d6818284403c3a97e9925ddf5d9c5498d7ba1312bf1b844614eadad382d0";
const basic = await selectedPinnedTests(path, digest, "username", [
  "should sign up with username",
  "should sign-in with username",
  "should redirect to callbackURL on sign-in (parity with sign-in/email)",
  "should not set redirect when callbackURL is omitted",
  "should update username",
  "should fail on duplicate username in sign-up",
  "should fail on duplicate username in update-user if user is different",
  "should fail on duplicate username in update-user with different casing",
  "should require a session in update-user before checking whether the username is taken",
  "should succeed on duplicate username in update-user if user is the same",
  "should preserve both username and displayUsername when updating both",
  "should fail on invalid username",
  "should fail on too short username",
  "should fail on empty username",
  "should check if username is unavailable",
  "should check if username is unavailable with different case (normalization)",
  "should check if username is available",
  "should reject invalid username format in isUsernameAvailable",
  "should reject too short username in isUsernameAvailable",
  "should reject too long username in isUsernameAvailable",
  "should not normalize displayUsername",
  "should not store an invalid displayUsername-only value as username",
  "should not replace an explicit empty username with displayUsername",
  "should preserve both username and displayUsername when both are provided",
]);
const normalizedSignIn = await selectedPinnedTests(path, digest, "username", [
  "should sign in with normalized username",
]);

const configured = [
  {
    profile: "signup-username-leetspeak",
    suite: "username custom normalization",
    titles: ["should sign up with username", "should fail on duplicate username"],
  },
  {
    profile: "signup-username-display-validator",
    suite: "username with displayUsername validation",
    titles: [
      "should accept valid displayUsername",
      "should reject invalid displayUsername",
      "should not validate inferred displayUsername during sign-up",
      "should update displayUsername with valid value",
      "should reject invalid displayUsername on update",
    ],
  },
  {
    profile: "signup-username-prefix-validator",
    suite: "isUsernameAvailable with custom validator",
    titles: [
      "should accept username with custom validator",
      "should reject username that doesn't match custom validator",
      "should reject username that doesn't match custom validator during sign-up/sign-in",
    ],
  },
  {
    profile: "signup-username-required",
    suite: "username email verification flow (no info leak)",
    titles: [
      "returns INVALID_USERNAME_OR_PASSWORD for wrong password even if email is unverified",
      "returns EMAIL_NOT_VERIFIED only after a correct password for an unverified user",
    ],
  },
  {
    profile: "signup-username-immutable",
    suite: "immutable username",
    titles: [
      "should sign up with username when immutable username is enabled",
      "should fail when trying to update username to a different value",
      "should succeed setting username if previously unset",
      "should succeed when updating username to the same value",
      "should succeed when updating displayUsername even with immutable username",
    ],
  },
  {
    profile: "signup-username-display-disabled",
    suite: "username with displayUsername disabled",
    titles: [
      "should sign up and normalize username without writing displayUsername",
      "should update username without writing displayUsername",
    ],
  },
] as const;

function sessionSetter(headers: Headers) {
  return ({ response }: { response: Response }) => {
    const cookie = parseSetCookieHeader(response.headers.get("set-cookie") ?? "").get(
      "better-auth.session_token",
    );
    expect(cookie).toBeDefined();
    headers.set("cookie", `better-auth.session_token=${cookie!.value}`);
  };
}

function usernameClientFor(ctx: ScenarioContext, profile: FixtureProfile) {
  const actor = ctx.actor("pinned-username", profile);
  return createAuthClient({
    baseURL: ctx.baseURL + authProfilePath(profile),
    plugins: [usernameClient({ displayUsername: profile !== "signup-username-display-disabled" })],
    fetchOptions: {
      customFetchImpl: (input, init) => actor.fetch(input, { ...init, credentials: "omit" }),
    },
  });
}

compatScenario("pinned username lifecycle assertions use the published client", async (ctx) => {
  const client = usernameClientFor(ctx, "signup-username-min-four");
  const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
  expect((await client.signUp.email(testUser)).error).toBeNull();
  const signInWithTestUser = async () => {
    const headers = new Headers();
    const { error } = await client.signIn.email({
      email: testUser.email,
      password: testUser.password,
      fetchOptions: { onSuccess: sessionSetter(headers) },
    });
    expect(error).toBeNull();
    return { headers };
  };
  await replayPinnedTests(basic, {
    client,
    expect,
    headers: new Headers(),
    sessionSetter,
    signInWithTestUser,
    USERNAME_ERROR_CODES,
  });
});

compatScenario("pinned username sign-in normalizes the supplied username", async (ctx) => {
  const client = usernameClientFor(ctx, "signup-username");
  await replayPinnedTests(normalizedSignIn, {
    expect,
    username,
    usernameClient,
    getTestInstance: () => ({ client }),
  });
});

for (const { profile, suite, titles } of configured) {
  const cases = await selectedPinnedTests(path, digest, suite, titles);
  compatScenario(`pinned username configuration assertions run for ${profile}`, async (ctx) => {
    await replayPinnedTests(cases, {
      client: usernameClientFor(ctx, profile),
      expect,
      sessionSetter,
      USERNAME_ERROR_CODES,
    });
  });
}
