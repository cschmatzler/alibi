import type { CookieOptions, FetchHandler, FrameworkCookiePlugin, RequestEvent } from "./index.mjs";

export interface AuthPathOptions {
  baseURL?:
    | string
    | { allowedHosts: readonly string[]; fallback?: string; protocol?: "http" | "https" | "auto" };
  basePath?: string;
}
export interface SvelteKitEvent extends RequestEvent {
  url: URL;
}
export interface SvelteKitAuth {
  handler: FetchHandler;
  options: AuthPathOptions;
}

export function isAuthPath(url: string | URL, options: AuthPathOptions): boolean;
export function toSvelteKitHandler(
  auth: SvelteKitAuth,
): (event: RequestEvent) => Response | Promise<Response>;

export function svelteKitHandler<Event extends SvelteKitEvent>(options: {
  auth: SvelteKitAuth;
  event: Event;
  resolve: (event: Event) => Response | Promise<Response>;
  building: boolean;
}): Promise<Response>;

export function sveltekitCookies(
  getRequestEvent: () =>
    | {
        cookies: {
          set(name: string, value: string, options: CookieOptions & { path: string }): void;
        };
      }
    | null
    | undefined,
): FrameworkCookiePlugin;
