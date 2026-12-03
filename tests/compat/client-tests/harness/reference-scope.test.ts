import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";

import { expect, test } from "vitest";

import { referenceEnvironmentDigest } from "../support/assurance/reference-scope";

test.skipIf(process.platform === "win32")(
  "reference scopes ignore the Nub shim nonce and bind its target and remaining launch environment",
  async () => {
    const directory = await mkdtemp(join(tmpdir(), "alibi-reference-environment-"));
    try {
      const candidate = join(directory, "nub");
      await writeFile(candidate, "first launcher");
      const scopedEnvironment = async (id: string, backend: string, target = candidate) => {
        const shim = join(directory, `nub-node-shim-${id}-${id.repeat(32)}`);
        await mkdir(shim);
        await symlink(target, join(shim, "node"));
        return {
          PATH: [shim, "/tools", "/user/bin"].join(delimiter),
          __NUB_AUGMENTED_PATH: shim,
          __NUB_AUGMENTED_PATH_PRESENT: "1",
          BETTER_AUTH_COMPAT_BACKEND: backend,
          NODE_OPTIONS: "--max-old-space-size=8192",
          HTTPS_PROXY: "",
        };
      };
      const reference = await scopedEnvironment("1", "");
      const parity = await scopedEnvironment("2", "sqlx");
      const scope = await referenceEnvironmentDigest(reference);
      expect(await referenceEnvironmentDigest(parity)).toBe(scope);
      expect(
        await referenceEnvironmentDigest({
          ...parity,
          PATH: [parity.__NUB_AUGMENTED_PATH, "/user/bin", "/tools"].join(delimiter),
        }),
      ).not.toBe(scope);
      expect(await referenceEnvironmentDigest({ ...parity, NODE_OPTIONS: "" })).not.toBe(scope);
      expect(
        await referenceEnvironmentDigest({ ...parity, HTTPS_PROXY: "http://localhost:8000" }),
      ).not.toBe(scope);
      expect(
        await referenceEnvironmentDigest({ ...parity, __NUB_AUGMENTED_PATH: "/other" }),
      ).not.toBe(scope);

      const otherDir = join(directory, "different");
      await mkdir(otherDir);
      const other = join(otherDir, "nub");
      await writeFile(other, "first launcher");
      expect(
        await referenceEnvironmentDigest(await scopedEnvironment("3", "sqlx", other)),
      ).not.toBe(scope);

      await writeFile(join(parity.__NUB_AUGMENTED_PATH, "cargo"), "");
      expect(await referenceEnvironmentDigest(parity)).not.toBe(scope);

      await writeFile(candidate, "changed launcher");
      expect(await referenceEnvironmentDigest(reference)).not.toBe(scope);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
