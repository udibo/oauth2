import { InvalidRequestError } from "../errors.ts";
import { validateCodeChallenge } from "../utils/pkce.ts";

/** Apply the same PKCE syntax and required policy before login and direct issuance. */
export function assertCodeChallenge(
  grant: {
    requirePKCE: boolean;
    validateChallengeMethod(method?: string | null): boolean;
  },
  params: { challenge?: string | null; challengeMethod?: string | null },
): void {
  const { challenge, challengeMethod } = params;
  if (grant.requirePKCE && !challenge) {
    throw new InvalidRequestError(
      "code_challenge required (PKCE is required for this grant)",
    );
  }
  if (challengeMethod && !challenge) {
    throw new InvalidRequestError(
      "code_challenge required when code_challenge_method is set",
    );
  }
  if (challenge && !grant.validateChallengeMethod(challengeMethod)) {
    throw new InvalidRequestError("unsupported code_challenge_method");
  }
  if (challenge && !validateCodeChallenge(challenge, challengeMethod)) {
    throw new InvalidRequestError(
      "code_challenge must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~",
    );
  }
}
