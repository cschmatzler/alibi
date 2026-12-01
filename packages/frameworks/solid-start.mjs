import { fetchHandler, routeHandlers } from "./handlers.mjs";

export function toSolidStartHandler(auth) {
  const handler = fetchHandler(auth);
  return routeHandlers(async (event) => handler(event.request));
}
