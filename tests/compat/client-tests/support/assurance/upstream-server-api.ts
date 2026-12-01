import { APIError } from "@better-auth/core/error";

import type { ScenarioContext } from "../scenario";

type ApiOptions = {
  body?: unknown;
  query?: unknown;
  params?: Record<string, string>;
  headers?: HeadersInit;
  asResponse?: boolean;
  returnHeaders?: boolean;
  returnStatus?: boolean;
};

type EndpointResult =
  | {
      ok: true;
      value: {
        response?: unknown;
        headers: Record<string, string>;
        cookies: string[];
        status?: number;
      };
    }
  | {
      ok: false;
      name: string;
      status: number | null;
      body: Record<string, unknown> | null;
      message: string;
      headers: Record<string, string> | null;
    };

/** Call the existing direct-dispatch fixture with genuine logical endpoint options. */
export function pinnedServerApi(ctx: ScenarioContext) {
  const fetch = ctx.actor("upstream-direct", "server-dispatch").fetch;
  return async (operation: string, options: ApiOptions = {}) => {
    const { headers, asResponse, returnHeaders, returnStatus, ...input } = options;
    const receipt = await fetch(`${ctx.baseURL}/__test/server-dispatch/call`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        operation,
        ...input,
        ...(headers !== undefined && { headers: Object.fromEntries(new Headers(headers)) }),
      }),
    });
    if (!receipt.ok) throw new Error(`Direct endpoint fixture failed with ${receipt.status}`);
    const { result } = (await receipt.json()) as { result: EndpointResult };
    if (!result.ok) {
      if (result.name !== "APIError" || result.status === null) throw new Error(result.message);
      const responseHeaders = new Headers(result.headers ?? undefined);
      if (asResponse) {
        return new Response(result.body === null ? null : JSON.stringify(result.body), {
          status: result.status,
          headers: responseHeaders,
        });
      }
      throw new APIError(
        result.status as ConstructorParameters<typeof APIError>[0],
        result.body ?? undefined,
        responseHeaders,
      );
    }

    const value = result.value;
    const responseHeaders = new Headers(value.headers);
    if (value.cookies.length) {
      responseHeaders.delete("set-cookie");
      for (const cookie of value.cookies) responseHeaders.append("set-cookie", cookie);
    }
    if (asResponse) {
      return new Response(value.response === undefined ? null : JSON.stringify(value.response), {
        status: value.status ?? 200,
        headers: responseHeaders,
      });
    }
    if (returnHeaders || returnStatus) {
      return {
        response: value.response,
        ...(returnHeaders && { headers: responseHeaders }),
        ...(returnStatus && { status: value.status }),
      };
    }
    return value.response;
  };
}
