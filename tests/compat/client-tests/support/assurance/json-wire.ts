/** JSON wire mutation operators that change a single observed body. */
export type JsonBodyMutation = {
  operator: "drop-field" | "change-value";
  pointer: readonly string[];
};

export type JsonBodyChange = { changed: false } | { changed: true; value: unknown };

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

/** Copy only the affected path. Unchanged subtrees remain shared. */
export function mutateJsonBody(body: unknown, mutation: JsonBodyMutation): JsonBodyChange {
  const { pointer, operator } = mutation;

  function change(current: unknown, depth: number): JsonBodyChange {
    if (depth === pointer.length) {
      if (operator !== "change-value" || record(current)) return { changed: false };
      const replacement =
        typeof current === "boolean"
          ? !current
          : typeof current === "number"
            ? current + 86400
            : typeof current === "string"
              ? `${current}__assurance_mutation`
              : "__assurance_mutation";
      return Object.is(current, replacement)
        ? { changed: false }
        : { changed: true, value: replacement };
    }

    const key = pointer[depth]!;
    if (!record(current) || !Object.hasOwn(current, key)) {
      return { changed: false };
    }

    if (operator === "drop-field" && depth + 1 === pointer.length) {
      if (Array.isArray(current)) {
        const updated = current.slice();
        updated.splice(Number(key), 1);
        return { changed: true, value: updated };
      }
      const updated = { ...current };
      delete updated[key];
      return { changed: true, value: updated };
    }

    const nested = change(current[key], depth + 1);
    if (!nested.changed) return nested;
    if (Array.isArray(current)) {
      const updated = current.slice();
      updated[Number(key)] = nested.value;
      return { changed: true, value: updated };
    }
    return { changed: true, value: { ...current, [key]: nested.value } };
  }

  return change(body, 0);
}
