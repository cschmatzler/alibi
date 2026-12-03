import { expect, vi } from "vitest";
import { z } from "zod";

import { digest } from "../../support/assurance/common";
import {
  cliConfigBindings,
  cliConfigDiagnosticCases,
} from "../../support/assurance/upstream-cli-config";
import { replayPinnedTests } from "../../support/assurance/upstream-tests";
import { compatScenario } from "../../support/scenario";

const snapshot = z.record(z.string(), z.boolean());
const receipt = z.object({
  probeSha256: z.string().regex(/^[0-9a-f]{64}$/),
  code: z.number(),
  stdout: z.string(),
  stderr: z.string(),
  files: z.object({ before: snapshot, after: snapshot }).optional(),
});

for (const pinned of cliConfigDiagnosticCases) {
  compatScenario(`pinned CLI ${pinned.name}`, async (ctx) => {
    const query = new URLSearchParams({ case: pinned.name });
    const response = await ctx.rawRequest({ path: `/api/auth/__test/cli-info?${query}` });
    expect(response.status).toBe(200);
    const [run] = z.tuple([receipt]).parse(response.body);
    expect(run.code, run.stderr).toBe(1);
    expect(run.stdout).toBe("");
    expect(run.stderr).toMatch(/^Couldn't (find the config file|load your auth config in)/);
    const inspected = new Set<string>();
    let used = false;
    await replayPinnedTests([pinned], {
      ...cliConfigBindings(
        async (probe) => {
          if (used || run.probeSha256 !== digest(JSON.stringify(probe))) {
            throw new Error("The CLI receipt did not match the pinned loader invocation");
          }
          used = true;
          return { config: null, error: run.stderr };
        },
        {
          // The original Vitest spy gets the corresponding real stderr emission.
          console: { error() {} },
          exists(file, when) {
            const snapshot = run.files?.[when];
            if (!snapshot || !Object.hasOwn(snapshot, file)) {
              throw new Error(`The CLI did not observe ${file} ${when} generation`);
            }
            inspected.add(file);
            return snapshot[file]!;
          },
        },
      ),
      expect,
      vi,
    });
    expect(used).toBe(true);
    expect([...inspected].sort()).toEqual(Object.keys(run.files?.after ?? {}).sort());
    return run;
  });
}
