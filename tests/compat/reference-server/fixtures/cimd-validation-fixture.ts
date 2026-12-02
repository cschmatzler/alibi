import {
  isCimdClientIdUrlCandidate,
  validateCimdMetadata,
  validateClientIdUrl,
  type CimdMetadataValidationOptions,
} from "@better-auth/cimd";

type ValidationInput = {
  clientId: string;
  document: unknown;
  options?: CimdMetadataValidationOptions;
};

function validate({ clientId, document, options }: ValidationInput) {
  return {
    candidate: isCimdClientIdUrlCandidate(clientId),
    urlError: validateClientIdUrl(clientId),
    document: validateCimdMetadata(clientId, document, options),
  };
}

export async function cimdValidation(request: Request) {
  const input = (await request.json()) as ValidationInput | ValidationInput[];
  return Response.json(Array.isArray(input) ? input.map(validate) : validate(input));
}
