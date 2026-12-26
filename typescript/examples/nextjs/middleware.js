import { NextResponse } from "next/server";
import { EncryptedCookieSessionStore } from "@udibo/oauth2/hono/bff";

export const config = { matcher: ["/account", "/api/orders"] };

export async function middleware(request) {
  const store = new EncryptedCookieSessionStore({
    secret: process.env.SESSION_SECRET,
    keyContext: "web-app-local",
  });
  const cookie = request.cookies.get("orders_session")?.value;
  const session = cookie && (await store.read(cookie));
  const response = session
    ? NextResponse.next()
    : request.nextUrl.pathname === "/account"
      ? NextResponse.redirect(new URL("/", request.url))
      : new NextResponse(null, { status: 401 });
  response.headers.set("X-Orders-Runtime", globalThis.EdgeRuntime);
  response.headers.set("Cache-Control", "no-store");
  return response;
}
