import { realpathSync } from "node:fs";

import { z } from "zod";

import { candidateSourceDigest, digest, fileDigest, harnessDigest, upstreamPin } from "./common.ts";

const sha256 = z.string().regex(/^[a-f0-9]{64}$/);

export const referenceScopeSchema = z
  .object({
    schemaVersion: z.literal(1),
    inventoryDigest: sha256,
    harnessDigest: sha256,
    sourceDigest: sha256,
    node: z.object({ runtime: sha256, executable: sha256 }).strict(),
    environmentDigest: sha256,
    selectionDigest: sha256,
  })
  .strict();

export type ReferenceScope = z.infer<typeof referenceScopeSchema>;

export function referenceScopeDigest(scope: ReferenceScope) {
  return digest(JSON.stringify(referenceScopeSchema.parse(scope)));
}

export function nodeRuntimeDigest() {
  return digest(
    JSON.stringify([
      realpathSync(process.execPath),
      process.platform,
      process.arch,
      process.versions,
    ]),
  );
}

export async function captureReferenceScope(
  inventoryDigest: string,
  selection: {
    paths: string[];
    shards: number;
    environment: Record<string, string | undefined>;
    replayDigest?: string;
  },
): Promise<ReferenceScope> {
  const environment = Object.entries(process.env)
    .filter(([name]) => name !== "BETTER_AUTH_COMPAT_BACKEND")
    .sort(([left], [right]) => left.localeCompare(right));
  // These services are mutable outside the harness. Their version and configuration
  // need an execution receipt of their own before dependent scopes can be shared.
  if (environment.some(([name]) => name.startsWith("BETTER_AUTH_TEST_"))) {
    throw new Error("Shared reference scopes currently require local, harness-owned fixtures");
  }
  if (environment.some(([name]) => name.startsWith("COMPAT_ASSURANCE_"))) {
    throw new Error("Shared reference scopes require runner-owned COMPAT_ASSURANCE variables");
  }
  const [harness, source, executable] = await Promise.all([
    harnessDigest(),
    candidateSourceDigest(),
    fileDigest(process.execPath),
  ]);
  return referenceScopeSchema.parse({
    schemaVersion: 1,
    inventoryDigest,
    harnessDigest: harness,
    sourceDigest: source,
    node: { runtime: nodeRuntimeDigest(), executable },
    environmentDigest: digest(JSON.stringify(environment)),
    selectionDigest: digest(
      JSON.stringify({
        release: [upstreamPin.version, upstreamPin.commit],
        ...selection,
        // Replays in different runs live at different paths.
        environment: { ...selection.environment, COMPAT_ASSURANCE_REPLAY: undefined },
      }),
    ),
  });
}
