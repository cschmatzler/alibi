export type ControlProbe =
  | { kind: "nullable"; start: number; end: number }
  | { kind: "condition"; start: number; end: number }
  | { kind: "body"; start: number; end: number; block: boolean };

export function controlFlowArms(id: string, probe: ControlProbe) {
  switch (probe.kind) {
    case "nullable":
      return [`${id}#continued`, `${id}#short-circuited`];
    case "condition":
      return [`${id}#true`, `${id}#false`];
    case "body":
      return [`${id}#entered`];
  }
}

/** Insert probes without evaluating optional operands twice or changing a method's receiver. */
export function instrumentControlFlow(
  text: string,
  probes: ReadonlyArray<{ id: string; probe: ControlProbe }>,
) {
  const edits: { offset: number; order: number; text: string }[] = [];
  for (const { id, probe } of probes) {
    const [entered, skipped] = controlFlowArms(id, probe);
    if (probe.kind !== "body") {
      const hook =
        probe.kind === "nullable" ? "__compatObserveNullable" : "__compatObserveCondition";
      edits.push(
        {
          offset: probe.start,
          order: 1,
          text: `globalThis.${hook}(${JSON.stringify(entered)},${JSON.stringify(skipped)},(`,
        },
        { offset: probe.end, order: 0, text: "))" },
      );
    } else {
      const call = `globalThis.__compatEnterControlFlow(${JSON.stringify(entered)});`;
      if (probe.block) edits.push({ offset: probe.start + 1, order: 1, text: call });
      else {
        edits.push(
          { offset: probe.start, order: 1, text: `{${call}` },
          { offset: probe.end, order: 0, text: "}" },
        );
      }
    }
  }
  if (!edits.length) return text;
  edits.sort((a, b) => a.offset - b.offset || a.order - b.order);
  const result: string[] = [];
  let end = 0;
  for (const edit of edits) {
    result.push(text.slice(end, edit.offset), edit.text);
    end = edit.offset;
  }
  result.push(text.slice(end));
  return result.join("");
}
