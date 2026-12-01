import { readFile, rm, symlink } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

type Change = {
  type: string;
  scope?: string;
  breaking?: boolean;
  branch?: string;
  files?: string[];
};

type ReleaseClassifier = {
  resolveDomain(scope: string | undefined, files: string[]): string;
  resolvePackage(scope: string | undefined, files: string[]): string;
  mapTypeToBump(type: string, breaking: boolean): string;
  classifyChangeType(type: string, breaking: boolean): string;
  isMaintenanceBranch(branch: string): boolean;
  FILTERED_DOMAINS: Set<string>;
  DOMAIN_ORDER: readonly string[];
};

async function loadClassifier(): Promise<ReleaseClassifier> {
  const { upstreamSource } = await import("../../client-tests/support/assurance/source");
  const checkout = await upstreamSource();
  try {
    const source = await readFile(
      join(checkout, "packages/release-tooling/src/change-classifier.ts"),
      "utf8",
    );
    const moduleURL = `data:text/javascript,${encodeURIComponent(stripTypeScriptTypes(source))}`;
    return (await import(moduleURL)) as ReleaseClassifier;
  } finally {
    await rm(checkout, { recursive: true, force: true });
  }
}

let classifier: Promise<ReleaseClassifier> | undefined;

export async function releaseClassificationFixture(request: Request) {
  const changes = (await request.json()) as Change[];
  const rules = await (classifier ??= loadClassifier());
  return Response.json(
    changes.map(({ type, scope, breaking = false, branch = "", files = [] }) => {
      const domain = rules.resolveDomain(scope, files);
      return {
        domain,
        package: rules.resolvePackage(scope, files),
        bump: rules.mapTypeToBump(type, breaking),
        changeType: rules.classifyChangeType(type, breaking),
        maintenance: rules.isMaintenanceBranch(branch),
        filtered: rules.FILTERED_DOMAINS.has(domain),
        domainOrder: rules.DOMAIN_ORDER,
      };
    }),
  );
}

type ParseHeader = (message: string) => {
  type: string;
  scope: string;
  subject: string;
  breaking: boolean;
};

async function loadHeaderParser(): Promise<ParseHeader> {
  const { upstreamSource } = await import("../../client-tests/support/assurance/source");
  const checkout = await upstreamSource();
  try {
    await symlink(
      fileURLToPath(new URL("../node_modules", import.meta.url)),
      join(checkout, "node_modules"),
      "junction",
    );
    const entry = join(checkout, "packages/release-tooling/src/conventional-header.ts");
    const { parseConventionalHeader } = await import(pathToFileURL(entry).href);
    return parseConventionalHeader as ParseHeader;
  } finally {
    await rm(checkout, { recursive: true, force: true });
  }
}

let headerParser: Promise<ParseHeader> | undefined;

export async function releaseConventionalHeaderFixture(request: Request) {
  const messages = (await request.json()) as string[];
  const parse = await (headerParser ??= loadHeaderParser());
  return Response.json(
    messages.map((message) => {
      try {
        return parse(message);
      } catch (error) {
        if (!(error instanceof Error)) throw error;
        return { error: error.message };
      }
    }),
  );
}
