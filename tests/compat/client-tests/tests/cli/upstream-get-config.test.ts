import { expect } from "vitest";
import { z } from "zod";

import { digest } from "../../support/assurance/common";
import {
  cliConfigBindings,
  cliConfigCases,
  cliConfigLoaderCases,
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

const loaderReceipt = receipt.extend({
  loader: z.object({
    config: z
      .object({
        emailAndPassword: z.object({ enabled: z.boolean() }),
        databaseIsFunction: z.boolean().optional(),
        socialProviders: z
          .object({
            github: z.object({
              clientId: z.literal("test-id").optional(),
              clientSecret: z.literal("test-secret").optional(),
            }),
          })
          .optional(),
        appName: z.string().optional(),
      })
      .nullable(),
    outputExisted: z.boolean().optional(),
    files: z
      .object({ exists: z.boolean(), empty: z.boolean(), decoyExists: z.boolean().optional() })
      .optional(),
  }),
});

for (const { kind, ...pinned } of cliConfigLoaderCases) {
  compatScenario(`pinned CLI ${pinned.name}`, async (ctx) => {
    const [name] = z.tuple([z.string()]).parse(pinned.probeNames);
    const query = new URLSearchParams({ case: name });
    const response = await ctx.rawRequest({ path: `/api/auth/__test/cli-info?${query}` });
    expect(response.status).toBe(200);
    const [run] = z.tuple([loaderReceipt]).parse(response.body);
    expect(run.code, run.stderr).toBe(0);
    const { config, files, outputExisted } = run.loader;
    if (kind === "placeholder" && (!files || outputExisted === undefined)) {
      throw new Error("Missing CLI placeholder observations");
    }

    let used = 0;
    await replayPinnedTests([pinned], {
      ...cliConfigBindings(
        async (probe) => {
          used++;
          expect(run.probeSha256).toBe(digest(JSON.stringify(probe)));
          if (!config) return { config };
          const { databaseIsFunction, ...values } = config;
          // The pinned assertion checks the adapter's presence. Keep the actual function private.
          return { config: { ...values, ...(databaseIsFunction && { database() {} }) } };
        },
        undefined,
        false,
        {
          kind,
          files: files && outputExisted !== undefined ? { files, outputExisted } : undefined,
        },
      ),
      expect,
    });
    expect(used).toBe(1);
    return run.loader;
  });
}
