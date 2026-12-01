const hopByHopHeaders = [
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
];

function endToEndHeaders(source) {
  const headers = new Headers(source);
  for (const name of headers.get("connection")?.split(",") ?? []) {
    const field = name.trim();
    if (field && /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(field)) headers.delete(field);
  }
  for (const name of hopByHopHeaders) headers.delete(name);
  return headers;
}

/**
 * Forward a public auth request to a configured Alibi server. Use the same
 * auth mount path on both hosts and configure Alibi for the public origin.
 */
export function createAlibiHandler(
  upstreamOrigin,
  { fetch: send = globalThis.fetch, getClientIP } = {},
) {
  const upstream = new URL(upstreamOrigin);
  if (
    !["http:", "https:"].includes(upstream.protocol) ||
    upstream.username ||
    upstream.password ||
    upstream.pathname !== "/" ||
    upstream.search ||
    upstream.hash
  ) {
    throw new TypeError("Alibi upstream must be an HTTP origin");
  }

  return async (request) => {
    const publicURL = new URL(request.url);
    const target = new URL(upstream);
    target.pathname = publicURL.pathname;
    target.search = publicURL.search;

    const headers = endToEndHeaders(request.headers);
    headers.delete("content-length");
    headers.set("accept-encoding", "identity");
    for (const name of ["forwarded", "x-forwarded-for", "x-forwarded-port", "x-real-ip"]) {
      headers.delete(name);
    }
    headers.set("host", publicURL.host);
    headers.set("x-forwarded-host", publicURL.host);
    headers.set("x-forwarded-proto", publicURL.protocol.slice(0, -1));
    const clientIP = await getClientIP?.(request);
    if (clientIP) headers.set("x-forwarded-for", clientIP);
    const body = request.body;
    const upstreamResponse = await send(
      new Request(target, {
        method: request.method,
        headers,
        body,
        ...(body && { duplex: "half" }),
        redirect: "manual",
        signal: request.signal,
      }),
    );

    const responseHeaders = endToEndHeaders(upstreamResponse.headers);
    const encodings = responseHeaders.get("content-encoding")?.toLowerCase().split(",");
    // Node fetch delivers decoded bytes when each coding is supported.
    if (
      upstreamResponse.body &&
      encodings?.every((coding) =>
        ["gzip", "x-gzip", "deflate", "br", "zstd"].includes(coding.trim()),
      )
    ) {
      responseHeaders.delete("content-encoding");
      responseHeaders.delete("content-length");
    }
    return new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: responseHeaders,
    });
  };
}

/**
 * Wrap a trusted application-owned dispatch function with framework hooks.
 * The dispatch receives the read-only render decision as an internal option.
 */
export function withFrameworkCookies(dispatch, plugins, { logger = console } = {}) {
  return async (call) => {
    const context = {
      call,
      plugins,
      logger,
      suppressSessionRefresh: false,
      response: undefined,
    };
    for (const plugin of plugins) await plugin.before?.(context);
    const response = await dispatch(call, {
      suppressSessionRefresh: context.suppressSessionRefresh,
    });
    context.response = response;
    for (const plugin of plugins) await plugin.after?.(context);
    return response;
  };
}
