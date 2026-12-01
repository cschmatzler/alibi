import { building } from "$app/environment";
import { svelteKitHandler as referenceHandler } from "better-auth/svelte-kit";
import { svelteKitHandler as candidateHandler } from "../candidate/svelte-kit.mjs";
import { cookieHeaders } from "./lib/auth.js";

async function forward(request) {
  const url = new URL(request.url);
  const headers = new Headers(cookieHeaders);
  headers.set(
    "location",
    `/finish?method=${request.method}&payload=${encodeURIComponent(await request.text())}&q=${url.searchParams.get("q")}`,
  );
  return new Response(null, { status: 307, headers });
}

export async function handle({ event, resolve }) {
  const reference = event.url.pathname.startsWith("/api/auth/reference");
  const handler = reference ? referenceHandler : candidateHandler;
  const variant = reference ? "reference" : "candidate";
  const auth = { handler: forward, options: { basePath: `/api/auth/${variant}` } };
  return handler({ auth, event, resolve, building });
}
