import { expect } from "vitest";
import { z } from "zod";

import { digest } from "../../support/assurance/common";
import {
  cliConfigBindings,
  cliConfigCases,
  tmpdirConfigCases,
} from "../../support/assurance/upstream-cli-config";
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

for (const pinned of [...cliConfigCases, ...tmpdirConfigCases]) {
  compatScenario(`pinned CLI ${pinned.name}`, async (ctx) => {
    const observations: {
      run: z.infer<typeof receipt>;
      report: z.infer<typeof info>["betterAuth"];
    }[] = [];
    for (const name of pinned.probeNames) {
      const query = new URLSearchParams({ case: name });
      const response = await ctx.rawRequest({ path: `/api/auth/__test/cli-info?${query}` });
      expect(response.status).toBe(200);
      const [run] = z.tuple([receipt]).parse(response.body);
      expect(run.code, run.stderr).toBe(0);
      observations.push({ run, report: info.parse(JSON.parse(run.stdout)).betterAuth });
    }
    let used = 0;
    await replayPinnedTests([pinned], {
      ...cliConfigBindings(
        async (probe) => {
          const observation = observations[used++];
          if (observation?.run.probeSha256 !== digest(JSON.stringify(probe))) {
            throw new Error(
              "The CLI receipt did not match the pinned getConfig project and invocation",
            );
          }
          return observation.report;
        },
        undefined,
        pinned.probeNames.length > 1,
      ),
      expect,
    });
    expect(used).toBe(observations.length);
    return observations.length === 1
      ? observations[0]!.report
      : observations.map(({ report }) => report);
  });
}
