import { realpathSync } from "node:fs";
import { readdir, realpath } from "node:fs/promises";
import { basename, delimiter, dirname, isAbsolute, join } from "node:path";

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

async function nubShimIdentity(directory: string) {
  try {
    const entries = await readdir(directory, { withFileTypes: true });
    const [entry] = entries;
    if (entries.length !== 1 || entry?.name !== "node" || !entry.isSymbolicLink()) return;
    const target = await realpath(join(directory, entry.name));
    if (basename(target) === "nub") return [dirname(directory), target, await fileDigest(target)];
  } catch {
    // An unrecognized or missing shim stays in the fingerprint verbatim.
  }
}

export async function referenceEnvironmentDigest(env: NodeJS.ProcessEnv = process.env) {
  const environment = Object.entries(env)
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
  // Nub prepends a private directory containing only its node symlink and stamps
  // the exact directory in its restoration marker. Compare the launcher behind
  // that entry and keep all other PATH entries in order.
  const path = env.PATH?.split(delimiter);
  const shim = env.__NUB_AUGMENTED_PATH;
  if (
    env.__NUB_AUGMENTED_PATH_PRESENT === "1" &&
    path &&
    shim &&
    path[0] === shim &&
    isAbsolute(shim) &&
    /^nub-node-shim-[1-9]\d*-[a-f0-9]{32}$/.test(basename(shim))
  ) {
    const identity = await nubShimIdentity(shim);
    if (identity) {
      return digest(
        JSON.stringify(
          environment.map(([name, value]) => {
            if (name === "PATH") return [name, [identity, ...path.slice(1)]];
            if (name === "__NUB_AUGMENTED_PATH") return [name, identity];
            return [name, value];
          }),
        ),
      );
    }
  }
  return digest(JSON.stringify(environment));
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
  const [harness, source, executable, environmentDigest] = await Promise.all([
    harnessDigest(),
    candidateSourceDigest(),
    fileDigest(process.execPath),
    referenceEnvironmentDigest(),
  ]);
  return referenceScopeSchema.parse({
    schemaVersion: 1,
    inventoryDigest,
    harnessDigest: harness,
    sourceDigest: source,
    node: { runtime: nodeRuntimeDigest(), executable },
    environmentDigest,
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
