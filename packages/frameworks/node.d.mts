import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from "node:http";

import type { AuthHandler } from "./index.mjs";

export function toNodeHandler(
  auth: AuthHandler,
): (request: IncomingMessage, response: ServerResponse) => Promise<void>;
export function fromNodeHeaders(headers: IncomingHttpHeaders): Headers;
