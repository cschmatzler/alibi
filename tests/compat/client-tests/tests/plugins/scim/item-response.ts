import { expect } from "vitest";

import {
  assertExactJsonResponses,
  rememberExactJsonResponse,
} from "../../../support/assurance/exact-json";
import { withWireOccurrence } from "../../../support/assurance/wire";

export async function assertScimItemResponse(
  baseURL: string,
  path: string,
  method: string,
  headers: Headers,
  send: () => Promise<Response>,
) {
  const url = new URL(path, baseURL);
  const item = /^\/__test\/profiles\/scim\/api\/auth\/scim\/v2\/(Users|Groups)\/([^/]+)$/.exec(
    url.pathname,
  );
  if (!item) throw new Error(`Expected a SCIM resource item path, got ${url.pathname}`);
  expect(headers.get("authorization")).toBe("Bearer group-reader");
  const user = item[1] === "Users";
  const id = decodeURIComponent(item[2]!);
  const operation = user ? "getSCIMUser" : "getSCIMGroup";
  const control = `/__test/server-api/scim?operation=${operation}`;
  async function readStoredItem() {
    // The test fixture dispatches the read through the direct API, outside
    // the HTTP item route whose response is under test.
    const receipt = await fetch(new URL(control, baseURL), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        params: { [user ? "userId" : "groupId"]: id },
        query: Object.fromEntries(url.searchParams),
        token: "group-reader",
      }),
    });
    expect(receipt.status).toBe(200);
    expect((await receipt.clone().json()).id).toBe(id);
    rememberExactJsonResponse(receipt, "POST", control);
    return receipt;
  }

  // Reads use the independently observed pre-request state. A successful
  // write is read back once so its committed fields and timestamps are exact.
  const before = method === "GET" ? await readStoredItem() : undefined;
  const route = `/__test/profiles/scim/api/auth/scim/v2/${item[1]}/{${user ? "userId" : "groupId"}}`;
  const response = await withWireOccurrence(url, method, route, "pinned-item", send);
  expect(response.status).toBe(200);
  await assertExactJsonResponses(response, before ?? (await readStoredItem()));
  return response;
}
