import type { AuthHandler, RequestEvent, RouteHandlers } from "./index.mjs";

export function toSolidStartHandler(auth: AuthHandler): RouteHandlers<RequestEvent>;
