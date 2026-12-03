import { expect } from "vitest";

import {
  assertExactJsonResponses,
  rememberExactJsonResponse,
} from "../../../support/assurance/exact-json";
import { withWireOccurrence } from "../../../support/assurance/wire";

type ScimCollection = "Users" | "Groups";
type ScimReader = "group-reader" | "other-reader";

export async function readScimCreatedItem(
  baseURL: string,
  collection: ScimCollection,
  token: ScimReader,
  input: Record<string, unknown>,
) {
  const field = collection === "Users" ? "userName" : "displayName";
  const value = input[field];
  if (typeof value !== "string") throw new Error(`Missing submitted SCIM ${field}`);
  const operation = collection === "Users" ? "listSCIMUsers" : "listSCIMGroups";
  const receipt = await fetch(new URL(`/__test/server-api/scim?operation=${operation}`, baseURL), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      token,
      query: { filter: `${field} eq ${JSON.stringify(value)}` },
    }),
  });
  expect(receipt.status).toBe(200);
  const { Resources, totalResults } = await receipt.json();
  expect(totalResults).toBe(1);
  expect(Resources).toHaveLength(1);
  expect(Resources[0][field]).toBe(value);
  return Resources[0];
}

/** Read the committed resource through the fixture's direct API. */
export async function readScimStoredItem(
  baseURL: string,
  collection: ScimCollection,
  id: string,
  token: ScimReader,
  query: Record<string, string> = {},
) {
  const user = collection === "Users";
  const operation = user ? "getSCIMUser" : "getSCIMGroup";
  const control = `/__test/server-api/scim?operation=${operation}`;
  const receipt = await fetch(new URL(control, baseURL), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      params: { [user ? "userId" : "groupId"]: id },
      query,
      token,
    }),
  });
  expect(receipt.status).toBe(200);
  expect((await receipt.clone().json()).id).toBe(id);
  rememberExactJsonResponse(receipt, "POST", control);
  return receipt;
}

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
  const collection: ScimCollection = item[1] === "Users" ? "Users" : "Groups";
  const id = decodeURIComponent(item[2]!);
  const readStoredItem = () =>
    readScimStoredItem(
      baseURL,
      collection,
      id,
      "group-reader",
      Object.fromEntries(url.searchParams),
    );

  // Reads use the independently observed pre-request state. A successful
  // write is read back once so its committed fields and timestamps are exact.
  const before = method === "GET" ? await readStoredItem() : undefined;
  const route = `/__test/profiles/scim/api/auth/scim/v2/${collection}/{${collection === "Users" ? "userId" : "groupId"}}`;
  const response = await withWireOccurrence(url, method, route, "pinned-item", send);
  expect(response.status).toBe(200);
  await assertExactJsonResponses(response, before ?? (await readStoredItem()));
  return response;
}
