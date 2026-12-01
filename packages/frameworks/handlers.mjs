export function fetchHandler(auth) {
  return "handler" in auth ? (request) => auth.handler(request) : (request) => auth(request);
}

export function routeHandlers(handler) {
  return { GET: handler, POST: handler, PATCH: handler, PUT: handler, DELETE: handler };
}
