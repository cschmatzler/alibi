import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

const cases = {
  ordinary: { status: 500, code: null, message: "Application handler failed" },
  coded: { status: 403, code: "APPLICATION_DENIED", message: "Application handler rejected" },
  "before-coded": {
    status: 409,
    code: "APPLICATION_BEFORE_DENIED",
    message: "Application before hook rejected",
  },
  "invalid-json": { status: 400, code: "BAD_REQUEST", message: "Invalid JSON in request body" },
  "method-miss": { status: 404, code: null, message: "" },
};

for (const mode of ["masked", "throw", "observer-rejection"] as const) {
  for (const kind of Object.keys(cases) as (keyof typeof cases)[]) {
    compatScenario(
      `onAPIError ${mode} ${kind} preserves the actual public handler return or exception boundary`,
      async (ctx) => {
        const state = async (action: "reset" | "state") => {
          const reply = await ctx.rawRequest({
            path: "/__test/user-lifecycle/control",
            method: "POST",
            json: { profile: "default", action },
          });
          expect(reply.status).toBe(200);
          return reply.body;
        };
        const before = await state("reset");
        const r = await ctx.rawRequest({
          path: "/__test/api-error/invoke",
          method: "POST",
          json: { mode, kind, marker: "actual-handler-marker" },
        });
        expect(r.status).toBe(200);
        const observed = r.body as any;
        const ranEndpoint = kind === "ordinary" || kind === "coded";
        expect(observed.events).toEqual(
          ranEndpoint
            ? [{ path: "/fixture-failure", method: "POST", marker: "actual-handler-marker" }]
            : [],
        );
        const { status, code, message } = cases[kind];
        const caught = kind === "ordinary" || kind === "before-coded" || kind === "invalid-json";
        expect(observed.errors).toEqual(
          mode !== "throw" && caught
            ? [
                {
                  status: kind === "ordinary" ? null : status,
                  code,
                  message,
                  basePath: `/__test/profiles/api-error-${mode}/api/auth`,
                },
              ]
            : [],
        );
        expect(await state("state")).toEqual(before);
        if (mode === "throw" && kind === "ordinary") {
          expect(observed.outcome).toBe("thrown");
          expect(observed.name).toBe("Error");
          expect(observed.message).toBe(message);
        } else {
          expect(observed.outcome).toBe("returned");
          expect(observed.status).toBe(status);
          expect(observed.body).toEqual(code ? { code, message } : "");
          expect(observed.headers["set-cookie"]).toEqual([]);
        }
        return ctx.snapshot({ before, observed });
      },
    );
  }
}
