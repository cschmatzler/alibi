import { createAuthorizationURL, RESERVED_AUTHORIZATION_PARAMS } from "@better-auth/core/oauth2";

type Input = Parameters<typeof createAuthorizationURL>[0];
export type AuthorizationUrlInput = Omit<Input, "options"> & {
  options: Extract<Input["options"], { clientId?: string | string[] }>;
};

export async function publishedAuthorizationUrl(input: AuthorizationUrlInput) {
  try {
    return (await createAuthorizationURL(input)).href;
  } catch (error) {
    return { error: (error as Error).message };
  }
}

export async function oauthAuthorizationUrls(request: Request) {
  const inputs = (await request.json()) as AuthorizationUrlInput[];
  return Response.json({
    urls: await Promise.all(inputs.map(publishedAuthorizationUrl)),
    reserved: RESERVED_AUTHORIZATION_PARAMS,
  });
}
