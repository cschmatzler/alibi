/** JSON wire mutation operators that change a single observed body. */
export type JsonBodyMutation = {
  operator: "drop-field" | "change-value";
  pointer: readonly string[];
};

export type JsonBodyChange = { changed: false } | { changed: true; value: unknown };

type Parent = { node: Record<string, unknown>; key: string };
type Edit = { parents: Parent[] } & ({ drop: true } | { drop: false; replacement: unknown });

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

function planEdit(body: unknown, { pointer, operator }: JsonBodyMutation): Edit | undefined {
  const parents: Parent[] = [];
  let current = body;
  for (const key of pointer) {
    if (!record(current) || !Object.hasOwn(current, key)) return;
    if (Array.isArray(current) && (!/^(?:0|[1-9]\d*)$/.test(key) || Number(key) >= current.length))
      return;
    parents.push({ node: current, key });
    current = current[key];
  }
  if (operator === "drop-field") {
    return parents.length ? { parents, drop: true } : undefined;
  }
  if (record(current)) return;
  const replacement =
    typeof current === "boolean"
      ? !current
      : typeof current === "number"
        ? current + 86400
        : typeof current === "string"
          ? `${current}__assurance_mutation`
          : "__assurance_mutation";
  if (!Object.is(current, replacement)) return { parents, drop: false, replacement };
}

/** An observed JSON field edit can be proved without cloning the document. */
export function hasJsonBodyChange(body: unknown, mutation: JsonBodyMutation): boolean {
  return planEdit(body, mutation) !== undefined;
}

/** Copy only the affected path. Unchanged subtrees remain shared. */
export function mutateJsonBody(body: unknown, mutation: JsonBodyMutation): JsonBodyChange {
  const edit = planEdit(body, mutation);
  if (!edit) return { changed: false };

  let value = edit.drop ? undefined : edit.replacement;
  for (let index = edit.parents.length - 1; index >= 0; index--) {
    const { node, key } = edit.parents[index]!;
    const drop = edit.drop && index === edit.parents.length - 1;
    if (Array.isArray(node)) {
      const updated = node.slice();
      const position = Number(key);
      if (drop) updated.splice(position, 1);
      else updated[position] = value;
      value = updated;
    } else if (drop) {
      const updated = { ...node };
      delete updated[key];
      value = updated;
    } else {
      value = { ...node, [key]: value };
    }
  }
  return { changed: true, value };
}
