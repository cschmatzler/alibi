import { expect, TestRunner } from "vitest";

import { digest } from "../../support/assurance/common";
import {
  cliInfoBindings,
  cliInfoCases,
  type InfoObservation,
} from "../../support/assurance/upstream-cli-info";
import { replayPinnedTests } from "../../support/assurance/upstream-tests";
import { compatScenario } from "../../support/scenario";

type InfoReceipt = InfoObservation & { probeSha256: string };

for (const pinned of cliInfoCases) {
  compatScenario(`pinned CLI ${pinned.name}`, async (ctx) => {
    const query = new URLSearchParams({ case: pinned.name });
    const response = await ctx.rawRequest({ path: `/api/auth/__test/cli-info?${query}` });
    expect(response.status).toBe(200);
    expect(response.body).toBeInstanceOf(Array);
    const runs = response.body as InfoReceipt[];
    let next = 0;
    const task = TestRunner.getCurrentTest();
    const previousSoftErrors = task?.result?.errors?.length ?? 0;
    await replayPinnedTests([pinned], {
      ...cliInfoBindings(async (probe) => {
        const run = runs[next++];
        if (!run || run.probeSha256 !== digest(JSON.stringify(probe))) {
          throw new Error(`CLI info receipt did not match pinned invocation ${next}`);
        }
        return run;
      }),
      expect,
    });
    // Vitest records soft failures on the task without throwing inside the pinned callback.
    const softErrors = task?.result?.errors?.slice(previousSoftErrors);
    if (softErrors?.length) {
      throw new AggregateError(softErrors, "Pinned CLI info assertions failed");
    }
    expect(next).toBe(runs.length);
    return runs;
  });
}
