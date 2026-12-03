import { expect } from "vitest";
import { z } from "zod";

import { digest } from "../../support/assurance/common";
import {
  cliGenerateBindings,
  cliGenerateCases,
} from "../../support/assurance/upstream-cli-generate";
import { replayPinnedTests } from "../../support/assurance/upstream-tests";
import { compatScenario } from "../../support/scenario";

const receipt = z.object({
  probeSha256: z.string().regex(/^[0-9a-f]{64}$/),
  status: z.number(),
  diagnostic: z.string(),
  output: z.object({ fileName: z.string(), code: z.string() }).nullable(),
});

compatScenario(
  "pinned Prisma and Drizzle generator assertions run against both project CLIs",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/cli-project-commands/pinned-generate",
    });
    expect(response.status).toBe(200);
    const receipts = z.record(z.string(), receipt).parse(response.body);
    expect(Object.keys(receipts).sort()).toEqual(cliGenerateCases.map(({ name }) => name).sort());

    for (const pinned of cliGenerateCases) {
      const observed = receipts[pinned.name]!;
      let used = false;
      await replayPinnedTests([pinned], {
        ...cliGenerateBindings(async (probe) => {
          if (used || observed.probeSha256 !== digest(JSON.stringify(probe))) {
            throw new Error("The generation receipt did not match the pinned generator inputs");
          }
          used = true;
          return observed;
        }),
        expect,
      });
      expect(used).toBe(true);
    }
    return receipts;
  },
  [],
  120_000,
);
