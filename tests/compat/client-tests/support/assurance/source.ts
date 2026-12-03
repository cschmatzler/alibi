import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";

import { parse } from "yaml";
import { z } from "zod";

import {
  CACHE_ROOT,
  command,
  digest,
  filesUnder,
  packageRoots,
  REFERENCE_ROOT,
  readJSON,
  upstreamPin,
} from "./common";

async function cacheArchive(path: string, bytes: Uint8Array) {
  const temporary = `${path}.${crypto.randomUUID()}.tmp`;
  try {
    await writeFile(temporary, bytes);
    await rename(temporary, path);
  } finally {
    await rm(temporary, { force: true });
  }
}

async function extractPublished(name: string, integrity: string) {
  await mkdir(CACHE_ROOT, { recursive: true });
  const cache = join(CACHE_ROOT, `${digest(integrity)}.tgz`);
  const cached = await readFile(cache).catch((error: unknown) => {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return;
    throw error;
  });
  let bytes: Uint8Array;
  if (cached) {
    bytes = cached;
  } else {
    const basename = name.split("/").at(-1)!;
    const response = await fetch(
      `https://registry.npmjs.org/${name}/-/${basename}-${upstreamPin.version}.tgz`,
      { signal: AbortSignal.timeout(120_000) },
    );
    if (!response.ok) {
      throw new Error(`Cannot download published oracle: ${name}`);
    }
    bytes = new Uint8Array(await response.arrayBuffer());
  }
  if (`sha512-${createHash("sha512").update(bytes).digest("base64")}` !== integrity) {
    throw new Error(`Published oracle integrity mismatch: ${name}`);
  }
  if (!cached) {
    await cacheArchive(cache, bytes);
  }
  const root = await mkdtemp(join(CACHE_ROOT, "published-"));
  try {
    const unpack = await command([
      "tar",
      "-xzf",
      cache,
      "--strip-components=1",
      "--no-same-owner",
      "--no-same-permissions",
      "-C",
      root,
    ]);
    if (unpack.code !== 0) {
      throw new Error(`Cannot unpack authenticated package: ${name}`);
    }
    const metadata = z
      .object({ name: z.string(), version: z.string() })
      .parse(await readJSON(join(root, "package.json")));
    if (metadata.name !== name || metadata.version !== upstreamPin.version) {
      throw new Error(`Wrong package identity for authenticated archive: ${name}`);
    }
    return root;
  } catch (error) {
    await rm(root, { recursive: true, force: true });
    throw error;
  }
}

/** Inspect a published distribution without installing or executing its dependencies. */
export async function withPublishedArchive(
  name: string,
  integrity: string,
  inspect: (path: string) => Promise<void>,
) {
  const root = await extractPublished(name, integrity);
  try {
    await inspect(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

/** Authenticate installed oracle bytes against the committed npm tarball integrity. */
export async function verifiedPublishedRoots() {
  const roots = await packageRoots();
  const lock = z
    .object({ packages: z.record(z.string(), z.unknown()) })
    .parse(parse(await readFile(join(REFERENCE_ROOT, "nub.lock"), "utf8")));

  for (const root of roots) {
    const entry = z
      .object({
        resolution: z.object({ integrity: z.string().regex(/^sha512-[A-Za-z0-9+/=]+$/) }),
      })
      .safeParse(lock.packages[`${root.name}@${upstreamPin.version}`]);

    if (!entry.success) {
      throw new Error(`Missing published integrity for ${root.name}`);
    }
    const distributionPin = upstreamPin.additionalPublishedIntegrities[root.name];
    if (distributionPin && distributionPin !== entry.data.resolution.integrity) {
      throw new Error(`Published integrity differs from the independent pin for ${root.name}`);
    }
    await withPublishedArchive(root.name, entry.data.resolution.integrity, async (extracted) => {
      const expected = (await filesUnder(extracted))
        .filter((path) => path.includes("/dist/") || path === join(extracted, "package.json"))
        .map((path) => relative(extracted, path))
        .sort();
      const installed = [
        "package.json",
        ...(await filesUnder(join(root.root, "dist"))).map((path) => relative(root.root, path)),
      ].sort();

      if (JSON.stringify(expected) !== JSON.stringify(installed)) {
        throw new Error(
          `Installed oracle file inventory differs from published package: ${root.name}`,
        );
      }

      for (const path of expected) {
        if (
          digest(await readFile(join(root.root, path))) !==
          digest(await readFile(join(extracted, path)))
        ) {
          throw new Error(
            `Installed oracle differs from authenticated published package: ${root.name}/${path}`,
          );
        }
      }
    });
  }

  return roots;
}

async function verifiedUpstreamArchive(): Promise<string> {
  const archive = join(CACHE_ROOT, `${upstreamPin.commit}.tar.gz`);
  await mkdir(CACHE_ROOT, { recursive: true });
  let bytes: Uint8Array;

  try {
    bytes = await readFile(archive);
  } catch (error) {
    if (!(error instanceof Error) || !("code" in error) || error.code !== "ENOENT") {
      throw error;
    }

    const response = await fetch(
      `https://codeload.github.com/better-auth/better-auth/tar.gz/${upstreamPin.commit}`,
      { signal: AbortSignal.timeout(120_000) },
    );

    if (!response.ok) {
      throw new Error(`Pinned upstream source download failed: ${response.status}`);
    }

    bytes = new Uint8Array(await response.arrayBuffer());

    if (digest(bytes) !== upstreamPin.archiveSha256) {
      throw new Error("Upstream archive checksum mismatch");
    }

    await cacheArchive(archive, bytes);
  }

  if (digest(bytes) !== upstreamPin.archiveSha256) {
    throw new Error("Cached upstream archive checksum mismatch");
  }
  return archive;
}

/** Read a regular source file from the pinned archive without unpacking the full tree. */
export async function readPinnedSourceFile(path: string, expectedDigest: string): Promise<string> {
  if (!/^packages\/[a-zA-Z0-9._/-]+$/.test(path) || path.split("/").includes("..")) {
    throw new Error(`Invalid upstream source path: ${path}`);
  }
  const archive = await verifiedUpstreamArchive();
  const result = await command([
    "tar",
    "-xzOf",
    archive,
    `better-auth-${upstreamPin.commit}/${path}`,
  ]);
  if (result.code !== 0 || result.timedOut) {
    throw new Error(`Could not read pinned upstream source ${path}: ${result.stderr}`);
  }
  if (digest(result.stdout) !== expectedDigest) {
    throw new Error(`Pinned upstream source checksum mismatch: ${path}`);
  }
  return result.stdout;
}

/** The verified archive, not an editable checkout, defines the upstream denominator. */
export async function upstreamSource(): Promise<string> {
  const archive = await verifiedUpstreamArchive();
  const directory = await mkdtemp(join(CACHE_ROOT, "upstream-"));

  try {
    const result = await command([
      "tar",
      "-xzf",
      archive,
      "--strip-components=1",
      "--no-same-owner",
      "--no-same-permissions",
      "-C",
      directory,
    ]);

    if (result.code !== 0) {
      throw new Error(`Could not extract verified source: ${result.stderr}`);
    }

    const metadata = (await readJSON(join(directory, "packages/better-auth/package.json"))) as {
      version?: unknown;
    };

    if (metadata.version !== upstreamPin.version) {
      throw new Error("Repository source version does not match published oracle");
    }

    return directory;
  } catch (error) {
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}
