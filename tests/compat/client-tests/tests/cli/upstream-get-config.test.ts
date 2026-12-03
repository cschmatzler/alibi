import { expect } from "vitest";
import { z } from "zod";

import { digest } from "../../support/assurance/common";
import { cliConfigBindings, cliConfigCases } from "../../support/assurance/upstream-cli-config";
import { replayPinnedTests } from "../../support/assurance/upstream-tests";
import { compatScenario } from "../../support/scenario";

const receipt = z.object({
  probeSha256: z.string().regex(/^[0-9a-f]{64}$/),
  code: z.number(),
  stdout: z.string(),
  stderr: z.string(),
});
const info = z.object({
  betterAuth: z.object({
    config: z.record(z.string(), z.json()).nullable(),
    error: z.string().optional(),
  }),
});

for (const pinned of cliConfigCases) {
  compatScenario(`pinned CLI ${pinned.name}`, async (ctx) => {
    const query = new URLSearchParams({ case: pinned.name });
    const response = await ctx.rawRequest({ path: `/api/auth/__test/cli-info?${query}` });
    expect(response.status).toBe(200);
    const [run] = z.tuple([receipt]).parse(response.body);
    expect(run.code, run.stderr).toBe(0);
    const report = info.parse(JSON.parse(run.stdout)).betterAuth;
    let used = false;
    await replayPinnedTests([pinned], {
      ...cliConfigBindings(async (probe) => {
        if (used || run.probeSha256 !== digest(JSON.stringify(probe))) {
          throw new Error(
            "The CLI receipt did not match the pinned getConfig project and invocation",
          );
        }
        used = true;
        return report;
      }),
      expect,
    });
    expect(used).toBe(true);
    return report;
  });
}
