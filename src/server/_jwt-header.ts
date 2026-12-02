import { base64urlDecode } from "../utils/crypto.ts";

export function jwtHeader(jwt: string): Record<string, unknown> | undefined {
  const [headerPart] = jwt.split(".");
  try {
    const header: unknown = JSON.parse(
      new TextDecoder().decode(base64urlDecode(headerPart)),
    );
    return header && typeof header === "object" && !Array.isArray(header)
      ? (header as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

export function isIdTokenType(typ: unknown): boolean {
  return (
    typ === undefined ||
    (typeof typ === "string" && typ.toLowerCase() === "jwt")
  );
}
