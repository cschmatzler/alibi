import {
  isCimdClientIdUrlCandidate,
  validateCimdMetadata,
  validateClientIdUrl,
  type CimdMetadataValidationOptions,
} from "@better-auth/cimd";

export async function cimdValidation(request: Request) {
  const { clientId, document, options } = (await request.json()) as {
    clientId: string;
    document: unknown;
    options?: CimdMetadataValidationOptions;
  };
  return Response.json({
    candidate: isCimdClientIdUrlCandidate(clientId),
    urlError: validateClientIdUrl(clientId),
    document: validateCimdMetadata(clientId, document, options),
  });
}
