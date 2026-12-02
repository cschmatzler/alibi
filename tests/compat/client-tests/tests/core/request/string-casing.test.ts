import { expect } from "vitest";

import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

type Observation = Record<"capitalized" | "camel" | "kebab" | "pascal" | "snake", string>;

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
  return observations;
});
