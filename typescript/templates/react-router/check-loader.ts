import { RouterContextProvider, redirectDocument } from "react-router";
import type { SessionState } from "@udibo/oauth2/client";
import { requestContext } from "./app/context.ts";

function dashboard(request: Request, context: RouterContextProvider) {
  if (context.get(requestContext).session.isAuthenticated) return null;
  const { pathname, search } = new URL(request.url);
  return redirectDocument(
    `/auth/login?return_to=${encodeURIComponent(pathname + search)}`,
  );
}

function check(session: SessionState) {
  const context = new RouterContextProvider();
  context.set(requestContext, { session, demoAccount: false });
  const request = new Request("https://app.example/dashboard?tab=billing");
  return dashboard(request, context);
}

const signedOut: SessionState = {
  isAuthenticated: false,
  user: null,
  sessionExpiresInSeconds: null,
  logoutUrl: null,
};
const response = check(signedOut);
if (!response || response.headers.get("x-remix-reload-document") !== "true") {
  throw new Error("Expected a document redirect");
}
const login = new URL(
  response.headers.get("Location") ?? "",
  "https://app.example",
);
if (login.origin !== "https://app.example") {
  throw new Error("Login must stay on the app origin");
}
const active = check({
  ...signedOut,
  isAuthenticated: true,
  user: { sub: "42" },
});
if (active !== null) throw new Error("Signed-in requests should continue");
console.log(
  response.status,
  login.pathname,
  login.searchParams.get("return_to"),
);
