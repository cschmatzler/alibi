export type ControlProbe =
  | { kind: "nullable"; start: number; end: number }
  | { kind: "local-nullable"; start: number; end: number; binding: string }
  | { kind: "condition"; start: number; end: number }
  | { kind: "body"; start: number; end: number; block: boolean };

export function controlFlowArms(id: string, probe: ControlProbe) {
  switch (probe.kind) {
    case "nullable":
    case "local-nullable":
      return [`${id}#continued`, `${id}#short-circuited`];
    case "condition":
      return [`${id}#true`, `${id}#false`];
    case "body":
      return [`${id}#entered`];
  }
}

/** Keep optional chains and their receiver references intact. */
export function instrumentControlFlow(
  text: string,
  probes: ReadonlyArray<{ id: string; probe: ControlProbe }>,
) {
  const edits: { offset: number; order: number; span: number; tie: number; text: string }[] = [];
  function wrap(start: number, end: number, opening: string, closing: string) {
    const span = end - start;
    const tie = edits.length;
    edits.push(
      { offset: start, order: 2, span: -span, tie, text: opening },
      { offset: end, order: 0, span, tie: -tie, text: closing },
    );
  }
  for (const { id, probe } of probes) {
    const [entered, skipped] = controlFlowArms(id, probe);
    if (probe.kind === "local-nullable") {
      wrap(
        probe.start,
        probe.end,
        `(globalThis.__compatObserveNullable(${JSON.stringify(entered)},${JSON.stringify(skipped)},${probe.binding}),`,
        ")",
      );
    } else if (probe.kind !== "body") {
      const hook =
        probe.kind === "nullable" ? "__compatObserveNullable" : "__compatObserveCondition";
      wrap(
        probe.start,
        probe.end,
        `globalThis.${hook}(${JSON.stringify(entered)},${JSON.stringify(skipped)},(`,
        "))",
      );
    } else {
      const call = `globalThis.__compatEnterControlFlow(${JSON.stringify(entered)});`;
      if (probe.block) {
        edits.push({ offset: probe.start + 1, order: 1, span: 0, tie: 0, text: call });
      } else {
        wrap(probe.start, probe.end, `{${call}`, "}");
      }
    }
  }
  if (!edits.length) return text;
  // Close the innermost interval first and open the outermost interval first.
  edits.sort(
    (a, b) => a.offset - b.offset || a.order - b.order || a.span - b.span || a.tie - b.tie,
  );
  const result: string[] = [];
  let end = 0;
  for (const edit of edits) {
    result.push(text.slice(end, edit.offset), edit.text);
    end = edit.offset;
  }
  result.push(text.slice(end));
  return result.join("");
}
