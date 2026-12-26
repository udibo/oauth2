/** HTTP operations used by the BFF adapters. @module */
export interface CookieAttributes {
  path: string;
  domain?: string | undefined;
  maxAge?: number;
  httpOnly: boolean;
  secure: boolean;
  sameSite: "Lax" | "Strict" | "None";
}

export interface Cookies<C> {
  readCookie(c: C, name: string): string | undefined;
  setCookie(c: C, name: string, value: string, options: CookieAttributes): void;
  deleteCookie(c: C, name: string, options: CookieAttributes): void;
}

export interface BffContext {
  req: {
    raw: Request;
    url: string;
    method: string;
    header(name: string): string | undefined;
    query(name: string): string | undefined;
    formData(): Promise<FormData>;
  };
  header(name: string, value: string): void;
  redirect(location: string, status?: 302 | 303): Response;
  json(value: object, status?: number): Response;
  body(
    value: ReadableStream<Uint8Array> | null,
    init: ResponseInit | 200,
  ): Response;
}
export type BffHandler<C> = (context: C) => Promise<Response>;
