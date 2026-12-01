export type FetchHandler = (request: Request) => Response | Promise<Response>;
export type AuthHandler = FetchHandler | { handler: FetchHandler };

export interface RequestEvent {
  request: Request;
}

export type RouteHandlers<Event> = Record<
  "GET" | "POST" | "PATCH" | "PUT" | "DELETE",
  (event: Event) => Promise<Response>
>;

export interface CookieOptions {
  maxAge?: number | undefined;
  expires?: Date | undefined;
  domain?: string | undefined;
  path?: string | undefined;
  secure?: boolean | undefined;
  httpOnly?: boolean | undefined;
  sameSite?: "strict" | "lax" | "none" | undefined;
  partitioned?: boolean | undefined;
}
export type SetCookie = (name: string, value: string, options: CookieOptions) => void;

export interface FrameworkCall {
  path?: string | null;
  transport?: "http" | "direct";
}
export interface FrameworkDispatchOptions {
  suppressSessionRefresh: boolean;
}
export interface FrameworkCookieContext<
  Call extends FrameworkCall,
> extends FrameworkDispatchOptions {
  readonly call: Call;
  readonly plugins: readonly FrameworkCookiePlugin<Call>[];
  readonly logger: Pick<Console, "warn">;
  response?: Response;
}
export interface FrameworkCookiePlugin<Call extends FrameworkCall = FrameworkCall> {
  readonly id: string;
  before?(context: FrameworkCookieContext<Call>): void | Promise<void>;
  after?(context: FrameworkCookieContext<Call>): void | Promise<void>;
}

export function createAlibiHandler(
  upstreamOrigin: string | URL,
  options?: {
    fetch?: typeof globalThis.fetch;
    getClientIP?: (request: Request) => string | undefined | Promise<string | undefined>;
  },
): (request: Request) => Promise<Response>;

export function withFrameworkCookies<Call extends FrameworkCall>(
  dispatch: (call: Call, options: FrameworkDispatchOptions) => Response | Promise<Response>,
  plugins: readonly FrameworkCookiePlugin<Call>[],
  options?: { logger?: Pick<Console, "warn"> },
): (call: Call) => Promise<Response>;
