import { readFile, stat } from "node:fs/promises";
import { relative, resolve, sep } from "node:path";

import { BaseSequencer, type TestSpecification } from "vitest/node";
import { z } from "zod";

export class AssuranceSequencer extends BaseSequencer {
  override async shard(files: TestSpecification[]): Promise<TestSpecification[]> {
    const { root, shard } = this.ctx.config;
    if (!shard) return files;

    const costPath = resolve(root, "../scenario-costs.json");
    const costs = z
      .record(z.string(), z.number().positive())
      .parse(JSON.parse(await readFile(costPath, "utf8")));
    const weighted = await Promise.all(
      files.map(async (file) => {
        const path = relative(root, file.moduleId).split(sep).join("/");
        const cost = costs[path] ?? (await stat(file.moduleId)).size;
        return { file, path, cost };
      }),
    );
    weighted.sort((a, b) => b.cost - a.cost || a.path.localeCompare(b.path));

    // Every Vitest process sees the same discovered files and committed costs.
    const groups = Array.from({ length: shard.count }, () => ({
      cost: 0,
      files: [] as TestSpecification[],
    }));
    for (const { file, cost } of weighted) {
      const group = groups.reduce((left, right) => (left.cost <= right.cost ? left : right));
      group.files.push(file);
      group.cost += cost;
    }
    return groups[shard.index - 1]?.files ?? [];
  }
}
