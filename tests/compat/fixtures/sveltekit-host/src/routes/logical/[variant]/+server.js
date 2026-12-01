import { auth, dispatch } from "../../../lib/auth.js";

export async function GET({ request, params }) {
  if (params.variant === "reference") {
    return Response.json(await auth.api.hostCookieProbe({ headers: request.headers }));
  }
  const response = await dispatch({ path: "/host-cookie-probe", transport: "logical" });
  return Response.json(await response.json());
}
