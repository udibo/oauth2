import { ServerError } from "../errors.ts";

export function assertTokenBudget(value: number, name: string): void {
  if (!(value > 0)) {
    throw new TypeError(`${name} must be a positive number of bytes`);
  }
}

export function isWithinTokenBudget(token: string, budget: number): boolean {
  return token.length <= budget;
}

export function assertTokenWithinBudget(
  token: string,
  budget: number,
  description: {
    kind: string;
    alg: string;
    clientId: string;
    option: string;
    advice: string;
  },
): void {
  if (isWithinTokenBudget(token, budget)) return;
  throw new ServerError(
    `the ${description.alg} ${description.kind} for client ${description.clientId} is ${token.length} bytes, over the ${budget}-byte ${description.option} budget: release fewer claims, sign with a smaller algorithm, or ${description.advice}`,
  );
}
