import { createAccessControl } from "better-auth/plugins/access";
import { beforeAll, expect } from "vitest";

import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const cases = await selectedPinnedTests(
  "packages/better-auth/src/plugins/access/access.test.ts",
  "ea581b3a2e2a14a0c10853aa3aa0c0104753c2ad0af8d55421ea26e12f0894c3",
  "access",
  [
    "should allow passing defined statements directly into newRole",
    "should accept dynamic role records",
    "should validate permissions",
    "should validate multiple resource permissions",
    "should validate multiple resource multiple permissions",
    "should validate using or connector",
    "should validate using or connector for a specific resource",
    "should fail when a resource is requested with an empty action list (array form)",
    "should fail when a resource is requested with an empty action list (object form)",
    "should fail when every requested resource is empty under OR across multiple resources",
    "should continue evaluating remaining resources under OR when an earlier resource is unknown to the role",
    "should still fail under OR when no resource matches, including unknown ones",
    "should fail under AND when a resource is unknown to the role",
    "should preserve unauthorized error formats for unknown and denied resources",
  ],
);

type Statements = Record<string, string[]>;
type Connector = "AND" | "OR";
type Actions = string[] | { actions: string[]; connector: Connector };
type Probe = {
  declared?: Statements;
  grants: Statements;
  request: [string, Actions][];
  connector?: Connector;
};
type Authorization = { success: true } | { success: false; error: string };

// The declarations and grants used by the selected suite's shared setup.
const statements = {
  project: ["create", "update", "delete", "delete-many"],
  ui: ["view", "edit", "comment", "hide"],
};
const primaryGrants = {
  project: ["create", "update", "delete"],
  ui: ["view", "edit", "comment"],
};
const looseStatements = { project: ["create", "update", "delete"] };

function bindings(observe: (probe: Probe) => Authorization) {
  function accessControl(declared: Statements) {
    return {
      newRole(grants: Statements) {
        return {
          authorize(request: Record<string, Actions>, connector?: Connector) {
            return observe({ declared, grants, request: Object.entries(request), connector });
          },
        };
      },
    };
  }
  const ac = accessControl(statements);
  return {
    ac,
    expect,
    statements,
    role1: ac.newRole(primaryGrants),
    looseRole: accessControl(looseStatements).newRole(looseStatements),
  };
}

const pinned = new Map<string, Probe>();
beforeAll(async () => {
  const reference = bindings((probe) => {
    pinned.set(JSON.stringify(probe), probe);
    return createAccessControl(probe.declared!)
      .newRole(probe.grants)
      .authorize(Object.fromEntries(probe.request), probe.connector);
  });
  for (const test of cases) await test.run(reference, { record: false });
});

function generatedProbes() {
  const probes: Probe[] = [];
  const declarations: { grants: Statements; names: [string, string] }[] = [
    { grants: primaryGrants, names: ["project", "ui"] },
    { grants: looseStatements, names: ["project", "audit"] },
    { grants: { "10": ["read"], "2": ["review"] }, names: ["10", "2"] },
    { grants: {}, names: ["project", "ui"] },
  ];
  const actions: Actions[] = [
    ["create"],
    ["read"],
    ["review"],
    ["create", "delete-many"],
    [],
    { actions: ["read", "review"], connector: "OR" },
    { actions: ["create", "update"], connector: "AND" },
    { actions: ["create", "delete-many"], connector: "OR" },
  ];
  for (const {
    grants,
    names: [first, second],
  } of declarations) {
    for (const connector of ["AND", "OR"] as const) {
      for (const left of actions) {
        for (const right of actions) {
          const request: Probe["request"] = [
            [first, left],
            [second, right],
          ];
          probes.push({ grants, request, connector });
          probes.push({ grants, request: [...request].reverse(), connector });
        }
      }
    }
  }
  return probes;
}

compatScenario(
  "pinned access control and ordered permission combinations match both runtimes",
  async (ctx) => {
    const generated = generatedProbes();
    const result = await ctx.rawRequest({
      path: "/api/auth/__test/access-utilities",
      method: "POST",
      json: [...pinned.values(), ...generated],
    });
    expect(result.status).toBe(200);
    const results = result.body as Authorization[];
    expect(results).toHaveLength(pinned.size + generated.length);
    const observations = new Map([...pinned.keys()].map((key, index) => [key, results[index]!]));
    const paired = bindings((probe) => {
      const key = JSON.stringify(probe);
      const observed = observations.get(key);
      if (!observed) throw new Error(`The pinned access case did not request ${key}`);
      return observed;
    });
    for (const test of cases) await test.run(paired);
    return results;
  },
);
