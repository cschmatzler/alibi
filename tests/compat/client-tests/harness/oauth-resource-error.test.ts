import { expect, test } from "vitest";

import { compareValues } from "../support/compare";

test("OAuth resource rejection preserves the identified client and literal resource", () => {
  const context = {
    leftBaseURL: "http://localhost:3001",
    rightBaseURL: "http://localhost:3002",
    leftStartedAt: 0,
    rightStartedAt: 0,
  };
  const route = "/__test/server-api/oauth-provider-clients";
  const resource = "https://example.test/linked-resource";
  const side = (
    name: string,
    owner = `${name}-client`,
    rejectedResource = resource,
    path = route,
  ) => ({
    observation: {
      client: { client_id: `${name}-client` },
      other: { client_id: `${name}-other` },
    },
    traces: [
      {
        path,
        method: "POST",
        responseStatus: 400,
        responseErrorBody: {
          error: "invalid_target",
          error_description: `client ${owner} is not linked to resource(s) ${rejectedResource}`,
        },
      },
    ],
  });
  const left = side("left");
  expect(compareValues(left, side("right"), context)).toEqual([]);

  const rejectedVariants = [
    side("right", "right-other"),
    side("right", "unobserved-client"),
    side("right", "right-client", "https://example.test/unrelated"),
    side("right", "right-client", resource, "/__test/another-route"),
  ];
  for (const variant of rejectedVariants) {
    expect(compareValues(left, variant, context).map(({ path }) => path)).toContain(
      "traces.0.responseErrorBody.error_description",
    );
  }
});
