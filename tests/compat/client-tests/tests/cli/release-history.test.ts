import { expect } from "vitest";

import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { compatScenario } from "../../support/scenario";

function receipt(code: number, diagnostic = "", stdout = "", actions = "") {
  return { code, diagnostic, stdout, actions };
}

function candidate(version: string, commit?: string) {
  const outputs = {
    release: String(Boolean(commit)),
    version,
    ...(commit ? { version_commit: commit } : {}),
  };
  return receipt(
    0,
    "",
    Object.entries(outputs)
      .map(([name, value]) => `Set output ${name} (${value.length} characters)\n`)
      .join(""),
    Object.entries(outputs)
      .map(([name, value]) => `${name}<<<delimiter>\n${value}\n<delimiter>\n`)
      .join(""),
  );
}

compatScenario(
  "release checks committed changesets and finds the original version commit across retries",
  async (ctx) => {
    const expected = {
      validVersion: receipt(0),
      invalidVersion: receipt(1, "Invalid version\n✖ must be a strict semantic version"),
      consumed: receipt(0),
      pending: receipt(1, "Release contains unconsumed changesets:\nA-extra\nZeta"),
      candidate: candidate("1.7.29", "a2ffc55edb7e987e6e09ec83f9c080f8319c177c"),
      published: candidate("1.7.28"),
      beta: candidate("1.8.0-beta.3", "e5eee497efc6b0a42301e98642b357cb4664209c"),
      missing: candidate("1.7.30"),
      missingTag: receipt(1, "No previous stable tag found"),
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-history`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
  [],
  120_000,
);
