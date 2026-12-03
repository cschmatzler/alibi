import type { NodePath } from "@babel/traverse";
type OptionalMemberExpression = Extract<NodePath["node"], { type: "OptionalMemberExpression" }>;

// V8 can print the source expression in native TypeErrors. Start with
// consumers whose diagnostics do not depend on the chain's operand spelling.
function valueConsumer(path: NodePath): boolean {
  for (
    let child = path, parent = child.parentPath;
    parent;
    child = parent, parent = child.parentPath
  ) {
    if (parent.isLogicalExpression()) continue;
    if (parent.isConditionalExpression()) {
      if (child.key === "test") return true;
      continue;
    }
    if (parent.isSequenceExpression()) {
      if (child.key !== parent.node.expressions.length - 1) return true;
      continue;
    }

    if (parent.isVariableDeclarator()) {
      return child.key === "init" && parent.get("id").isIdentifier();
    }
    if (
      parent.isCallExpression() ||
      parent.isOptionalCallExpression() ||
      parent.isNewExpression()
    ) {
      return child.listKey === "arguments";
    }
    if (parent.isObjectProperty()) {
      return child.key === "value" && !!parent.parentPath?.isObjectExpression();
    }
    // Template substitutions and object spreads consume values. Iterable
    // spreads can report the operand spelling in a native TypeError.
    if (parent.isSpreadElement()) return !!parent.parentPath?.isObjectExpression();
    if (parent.isTemplateLiteral()) return child.listKey === "expressions";
    if (parent.isArrayExpression()) return child.listKey === "elements";
    if (parent.isUnaryExpression()) return ["!", "typeof", "void"].includes(parent.node.operator);
    if (parent.isBinaryExpression()) return ["===", "!=="].includes(parent.node.operator);
    if (
      parent.isIfStatement() ||
      parent.isWhileStatement() ||
      parent.isDoWhileStatement() ||
      parent.isForStatement()
    ) {
      return child.key === "test";
    }
    return (
      parent.isReturnStatement() ||
      parent.isThrowStatement() ||
      parent.isExpressionStatement() ||
      parent.isExportDefaultDeclaration()
    );
  }
  return false;
}

/** Start the frame in a block that executes with the chain, after its directives. */
function frameDeclaration(path: NodePath) {
  for (
    let child = path, parent = child.parentPath;
    parent;
    child = parent, parent = child.parentPath
  ) {
    if (parent.isFunction()) {
      return child.key === "body" && child.isBlockStatement()
        ? child.node.body[0]?.start
        : undefined;
    }
    if (parent.isProgram()) return parent.node.body[0]?.start;
    if (
      parent.isClassProperty() ||
      parent.isClassPrivateProperty() ||
      parent.isStaticBlock() ||
      parent.isDecorator()
    ) {
      return;
    }
  }
}

export function laterMemberChain(path: NodePath) {
  if (!path.isOptionalMemberExpression() || path.scope.getBinding("globalThis")) return;
  const parent = path.parentPath;
  if (
    !path.node.extra?.parenthesized &&
    ((path.key === "object" && parent?.isOptionalMemberExpression()) ||
      (path.key === "callee" && parent?.isOptionalCallExpression()))
  ) {
    return;
  }
  if (!valueConsumer(path)) return;
  const declaration = frameDeclaration(path);
  if (declaration == null) return;

  const decisions: OptionalMemberExpression[] = [];
  let operand = path.node;
  for (;;) {
    // Keep computed keys and their conversions in the original member access.
    // Only the receiver of each explicit optional operator is wrapped.
    if (!operand.computed && operand.property.type !== "Identifier") return;
    if (operand.optional) decisions.unshift(operand);
    const object = operand.object;
    if (object.type === "OptionalCallExpression") return;
    if (object.type !== "OptionalMemberExpression") break;
    if (object.extra?.parenthesized) return;
    operand = object;
  }
  if (decisions.length < 2) return;

  let suspends = false;
  path.traverse({
    "AwaitExpression|YieldExpression"() {
      suspends = true;
    },
  });
  if (!suspends) return { decisions, declaration };
}
