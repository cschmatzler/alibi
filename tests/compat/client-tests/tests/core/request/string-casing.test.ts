import { expect } from "vitest";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";
import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

type Observation = Record<"capitalized" | "camel" | "kebab" | "pascal" | "snake", string>;

// Complete fixture output for the pinned inputs, including the expected
// strings that the replay also sends as inputs.
const casing: Record<string, [string, string, string, string, string]> = {
  hello: ["Hello", "hello", "hello", "Hello", "hello"],
  Hello: ["Hello", "hello", "hello", "Hello", "hello"],
  HELLO: ["HELLO", "hello", "hello", "Hello", "hello"],
  "": ["", "", "", "", ""],
  userId: ["UserId", "userId", "user-id", "UserId", "user_id"],
  user_id: ["User_id", "userId", "user-id", "UserId", "user_id"],
  UserId: ["UserId", "userId", "user-id", "UserId", "user_id"],
  USER_ID: ["USER_ID", "userID", "user-id", "UserId", "user_id"],
  URL: ["URL", "url", "url", "Url", "url"],
  url: ["Url", "url", "url", "Url", "url"],
  URLPath: ["URLPath", "urlPath", "url-path", "UrlPath", "url_path"],
  url_path: ["Url_path", "urlPath", "url-path", "UrlPath", "url_path"],
  "my-kebab-case": [
    "My-kebab-case",
    "myKebabCase",
    "my-kebab-case",
    "MyKebabCase",
    "my_kebab_case",
  ],
  my_kebab_case: ["My_kebab_case", "myKebabCase", "my-kebab-case", "MyKebabCase", "my_kebab_case"],
  foo123Bar: ["Foo123Bar", "foo123Bar", "foo123-bar", "Foo123Bar", "foo123_bar"],
  foo123_bar: ["Foo123_bar", "foo123Bar", "foo123-bar", "Foo123Bar", "foo123_bar"],
  "it's a test": ["It's a test", "itsATest", "its-a-test", "ItsATest", "its_a_test"],
  its_a_test: ["Its_a_test", "itsATest", "its-a-test", "ItsATest", "its_a_test"],
  한글Test: ["한글Test", "한글Test", "한글-test", "한글Test", "한글_test"],
  한글_test: ["한글_test", "한글Test", "한글-test", "한글Test", "한글_test"],
  user_한글_id: ["User_한글_id", "user한글Id", "user-한글-id", "User한글Id", "user_한글_id"],
  caféBar: ["CaféBar", "caféBar", "café-bar", "CaféBar", "café_bar"],
  café_bar: ["Café_bar", "caféBar", "café-bar", "CaféBar", "café_bar"],
  "user-id": ["User-id", "userId", "user-id", "UserId", "user_id"],
  "url-path": ["Url-path", "urlPath", "url-path", "UrlPath", "url_path"],
  URL_PATH: ["URL_PATH", "urlPATH", "url-path", "UrlPath", "url_path"],
  urlPATH: ["UrlPATH", "urlPATH", "url-path", "UrlPath", "url_path"],
  myKebabCase: ["MyKebabCase", "myKebabCase", "my-kebab-case", "MyKebabCase", "my_kebab_case"],
  UrlPath: ["UrlPath", "urlPath", "url-path", "UrlPath", "url_path"],
  get: ["Get", "get", "get", "Get", "get"],
  Get: ["Get", "get", "get", "Get", "get"],
  POST: ["POST", "post", "post", "Post", "post"],
  Post: ["Post", "post", "post", "Post", "post"],
  MyKebabCase: ["MyKebabCase", "myKebabCase", "my-kebab-case", "MyKebabCase", "my_kebab_case"],
  한글test: ["한글test", "한글Test", "한글-test", "한글Test", "한글_test"],
};

const suite = await pinnedPureTests(
  "packages/core/src/utils/string.test.ts",
  "f23847aabff976b2dfc6b8c33d6faadca2636705abbd3f23069830415305e4d1",
  {
    "./string": [
      "capitalizeFirstLetter",
      "toCamelCase",
      "toKebabCase",
      "toPascalCase",
      "toSnakeCase",
    ],
  },
);

compatScenario("the pinned string casing assertions pass for both runtimes", async (ctx) => {
  const expected = suite.inputs.map((input) => {
    if (!Object.hasOwn(casing, input)) {
      throw new Error(`Missing casing fixture for ${JSON.stringify(input)}`);
    }
    const [capitalized, camel, kebab, pascal, snake] = casing[input]!;
    return { capitalized, camel, kebab, pascal, snake };
  });
  const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/string-casing`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(suite.inputs),
  });
  expect(response.status).toBe(200);
  const observations = (await response.json()) as Observation[];
  expect(observations).toHaveLength(suite.inputs.length);
  const byInput = new Map(suite.inputs.map((input, index) => [input, observations[index]!]));
  function read(field: keyof Observation) {
    return (input: string) => {
      const observation = byInput.get(input);
      if (observation === undefined)
        throw new Error(`The pinned string case did not request ${JSON.stringify(input)}`);
      return observation[field];
    };
  }
  suite.run({
    expect,
    capitalizeFirstLetter: read("capitalized"),
    toCamelCase: read("camel"),
    toKebabCase: read("kebab"),
    toPascalCase: read("pascal"),
    toSnakeCase: read("snake"),
  });
  assertExactJsonModelPayload(response, observations, expected);
  return observations;
});
