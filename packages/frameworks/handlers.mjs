export function fetchHandler(auth) {
  return (request) => ("handler" in auth ? auth.handler(request) : auth(request));
}

export function routeHandlers(handler) {
  return { GET: handler, POST: handler, PATCH: handler, PUT: handler, DELETE: handler };
}
