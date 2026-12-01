import { toNodeHandler as toNode } from "better-call/node";

export function toNodeHandler(auth) {
  return toNode("handler" in auth ? auth.handler : auth);
}

export function fromNodeHeaders(nodeHeaders) {
  const headers = new Headers();
  for (const [name, value] of Object.entries(nodeHeaders)) {
    if (Array.isArray(value)) {
      for (const entry of value) headers.append(name, entry);
    } else if (value !== undefined) {
      headers.set(name, value);
    }
  }
  return headers;
}
