import { addSegment, GenMapping, setSourceContent, toEncodedMap } from "@jridgewell/gen-mapping";
import { createInstrumenter } from "istanbul-lib-instrument";

type SourceInsertion = { offset: number; text: string };
export type ControlProbe =
  | { kind: "nullable"; start: number; end: number }
  | { kind: "local-nullable"; start: number; end: number; binding: string }
  | { kind: "chain-nullable"; start: number; end: number; frame: string; initializeAt?: number }
  | { kind: "condition"; start: number; end: number }
  | { kind: "body"; start: number; end: number; block: boolean };

export function controlFlowArms(id: string, probe: ControlProbe) {
  switch (probe.kind) {
    case "nullable":
    case "local-nullable":
    case "chain-nullable":
      return [`${id}#continued`, `${id}#short-circuited`];
    case "condition":
      return [`${id}#true`, `${id}#false`];
    case "body":
      return [`${id}#entered`];
  }
}

type Probes = ReadonlyArray<{ id: string; probe: ControlProbe }>;

/** Keep optional chain results and their receiver references intact. */
function prepareControlFlow(
  text: string,
  probes: Probes,
  source?: string,
  insertions: readonly SourceInsertion[] = [],
) {
  const edits = insertions.map((insertion) => ({ ...insertion, order: 1, span: 0, tie: 0 }));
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
    if (probe.kind === "chain-nullable") {
      let frame = probe.frame;
      if (probe.initializeAt !== undefined) {
        edits.push({
          offset: probe.initializeAt,
          order: 1,
          span: 0,
          tie: 0,
          text: `let ${frame};`,
        });
        // The outermost observer captures the frame before evaluating its
        // operand, so the inner observers and reentrant calls keep their own state.
        frame = `(${frame}={open:true})`;
      }
      wrap(
        probe.start,
        probe.end,
        `globalThis.__compatObserveChainNullable(${frame},${JSON.stringify(entered)},${JSON.stringify(skipped)},(`,
        "))",
      );
    } else if (probe.kind === "local-nullable") {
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
  if (!edits.length) return { code: text };
  // Close the innermost interval first and open the outermost interval first.
  edits.sort(
    (a, b) => a.offset - b.offset || a.order - b.order || a.span - b.span || a.tie - b.tie,
  );
  const result: string[] = [];
  let end = 0;
  const mapping =
    source && (insertions.length || probes.some(({ probe }) => probe.kind === "chain-nullable"))
      ? new GenMapping()
      : undefined;
  let line = 0;
  let originalColumn = 0;
  let generatedColumn = 0;
  function copy(to: number) {
    const piece = text.slice(end, to);
    result.push(piece);
    if (mapping && source) {
      for (let offset = 0; offset < piece.length; offset++) {
        if (piece[offset] === "\n") {
          line++;
          originalColumn = 0;
          generatedColumn = 0;
        } else {
          addSegment(mapping, line, generatedColumn++, source, line, originalColumn++);
        }
      }
    }
    end = to;
  }
  for (const edit of edits) {
    copy(edit.offset);
    if (mapping) {
      addSegment(mapping, line, generatedColumn);
      generatedColumn += edit.text.length;
    }
    result.push(edit.text);
  }
  copy(text.length);
  if (mapping && source) setSourceContent(mapping, source, text);
  return { code: result.join(""), map: mapping && toEncodedMap(mapping) };
}

export function instrumentControlFlow(text: string, probes: Probes) {
  return prepareControlFlow(text, probes).code;
}

export function compileControlFlowCoverage(
  text: string,
  probes: Probes,
  id: string,
  source: string,
  insertions?: readonly SourceInsertion[],
) {
  const { code, map } = prepareControlFlow(text, probes, source, insertions);
  const instrumenter = createInstrumenter({
    esModules: true,
    compact: true,
    coverageVariable: "__compatCoverage",
    produceSourceMap: !!map,
  });
  // Istanbul accepts the standard numeric source-map version. Its legacy type
  // declaration describes that version as a string.
  const inputSourceMap = map as unknown as Parameters<typeof instrumenter.instrumentSync>[2];
  const result = instrumenter.instrumentSync(code, id, inputSourceMap);
  if (!map) return result;
  const composed = instrumenter.lastSourceMap();
  if (!composed) throw new Error("Missing composed control-flow source map");
  return `${result}\n//# sourceMappingURL=data:application/json;base64,${Buffer.from(JSON.stringify(composed)).toString("base64")}\n`;
}

export function observeChainNullable(
  hit: (id: string) => void,
  frame: { open: boolean },
  continued: string,
  shortCircuited: string,
  value: unknown,
) {
  if (frame.open) {
    frame.open = value !== null && value !== undefined;
    hit(frame.open ? continued : shortCircuited);
  }
  return value;
}
