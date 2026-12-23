import { generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { Secret } from "../models/secret.ts";
import { assert, describe, expect, it, vi } from "vitest";
import { FakeTime } from "../_test_fake-time.ts";
import { render, screen } from "@testing-library/react";
import {
  act,
  type ReactNode,
  StrictMode,
  startTransition,
  Suspense,
} from "react";

import { BffClient } from "../client/bff-client.ts";
import { DirectClient } from "../client/direct-client.ts";
import {
  MemoryRefreshTokenStorage,
  MemoryTokenStorage,
} from "../client/storage.ts";
import { OAuth2Callback } from "./callback.tsx";
import { OAuth2Provider } from "./provider.tsx";
import { RequireAuth } from "./require-auth.tsx";
import { useAuthorization } from "./use-authorization.ts";
import { useBffClient, useDirectClient, useOAuth2 } from "./use-oauth2.ts";
import {
  createMockBffClient,
  createMockDirectClient,
  createMockOAuth2Client,
  MockOAuth2Provider,
} from "./testing.tsx";

function Probe(): ReactNode {
  const { isAuthenticated, isLoading, user } = useOAuth2();
  return (
    <div>
      <span data-testid="loading">{String(isLoading)}</span>
      <span data-testid="auth">{String(isAuthenticated)}</span>
      <span data-testid="user">{user ? String(user.sub) : "none"}</span>
    </div>
  );
}

function stubLocation(): { assigned: string[] } & Disposable {
  const assigned: string[] = [];
  const realLocation = window.location;
  Object.defineProperty(window, "location", {
    configurable: true,
    value: {
      origin: realLocation.origin,
      pathname: "/account",
      search: "",
      assign: (url: string) => assigned.push(url),
    },
  });
  return {
    assigned,
    [Symbol.dispose]() {
      Object.defineProperty(window, "location", {
        configurable: true,
        value: realLocation,
      });
    },
  };
}

async function renewTimesOver(
  time: FakeTime,
  client: { renewSession(): Promise<unknown> },
  durationMs: number,
): Promise<number[]> {
  const start = time.now;
  const times: number[] = [];
  const renewSession = client.renewSession.bind(client);
  vi.spyOn(client, "renewSession").mockImplementation(() => {
    times.push(time.now - start);
    return renewSession();
  });
  for (let elapsed = 0; elapsed < durationMs; elapsed += 1_000) {
    await act(async () => {
      await time.tickAsync(1_000);
    });
  }
  return times;
}

function AuthorizationProbe(): ReactNode {
  const authorization = useAuthorization();
  return (
    <div>
      <span data-testid="can">{String(authorization.can("posts:write"))}</span>
      <span data-testid="org">
        {String(authorization.inOrganization({ kind: "id", id: "org-1" }))}
      </span>
      <span data-testid="role">{String(authorization.hasRole("editor"))}</span>
    </div>
  );
}

describe("useAuthorization", () => {
  it("derives the checks from the session's claims", () => {
    const client = createMockOAuth2Client({
      isAuthenticated: true,
      user: {
        sub: "u1",
        roles: ["editor"],
        permissions: ["posts:write"],
        org_id: "org-1",
        org_slug: "acme",
        org_roles: ["admin"],
      },
    });
    render(
      <MockOAuth2Provider client={client}>
        <AuthorizationProbe />
      </MockOAuth2Provider>,
    );
    expect(screen.getByTestId("can").textContent).toBe("true");
    expect(screen.getByTestId("org").textContent).toBe("true");
    expect(screen.getByTestId("role").textContent).toBe("true");
  });

  it("answers everything false for an anonymous session", () => {
    const client = createMockOAuth2Client({ isAuthenticated: false });
    render(
      <MockOAuth2Provider client={client}>
        <AuthorizationProbe />
      </MockOAuth2Provider>,
    );
    expect(screen.getByTestId("can").textContent).toBe("false");
    expect(screen.getByTestId("org").textContent).toBe("false");
    expect(screen.getByTestId("role").textContent).toBe("false");
  });
});

function unsignedIdToken(claims: Record<string, unknown>): string {
  const payload = btoa(JSON.stringify(claims))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
  return `e30.${payload}.sig`;
}

const USERINFO_URL = "http://localhost/userinfo";

function signedInDirectClient(options: {
  idTokenClaims: Record<string, unknown>;
  userInfo: () => Record<string, unknown> | Response;
}): { client: DirectClient; userInfoRequests: Request[] } {
  const tokenStorage = new MemoryTokenStorage();
  tokenStorage.set({
    accessToken: new Secret("at-1"),
    tokenType: "Bearer",
    accessTokenExpiresAt: Date.now() + 3_600_000,
    idToken: new Secret(unsignedIdToken(options.idTokenClaims)),
  });
  const userInfoRequests: Request[] = [];
  const client = new DirectClient({
    clientId: "spa",
    endpoints: { token: "http://localhost/token", userInfo: USERINFO_URL },
    tokenStorage,
    refreshTokenStorage: new MemoryRefreshTokenStorage(),
    fetch: ((input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init);
      if (request.url !== USERINFO_URL) {
        return Promise.resolve(new Response(null, { status: 404 }));
      }
      userInfoRequests.push(request);
      const answer = options.userInfo();
      return Promise.resolve(
        answer instanceof Response ? answer : Response.json(answer),
      );
    }) as typeof fetch,
  });
  return { client, userInfoRequests };
}

describe("useAuthorization under OAuth2Provider", () => {
  const editorClaims = {
    roles: ["editor"],
    permissions: ["posts:write"],
    org_id: "org-1",
    org_slug: "acme",
    org_roles: ["admin"],
  };

  it("reads a DirectClient's authorization claims from UserInfo when the ID token carries none", async () => {
    const { client, userInfoRequests } = signedInDirectClient({
      idTokenClaims: { sub: "u1" },
      userInfo: () => ({ sub: "u1", ...editorClaims }),
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("user").textContent).toBe("u1");
    expect(screen.getByTestId("can").textContent).toBe("true");
    expect(screen.getByTestId("org").textContent).toBe("true");
    expect(screen.getByTestId("role").textContent).toBe("true");
    expect(
      userInfoRequests.map((request) => request.headers.get("Authorization")),
    ).toStrictEqual(["Bearer at-1"]);
  });

  it("reads UserInfo once per sign-in, however often the tree renders", async () => {
    const { client, userInfoRequests } = signedInDirectClient({
      idTokenClaims: { sub: "u1" },
      userInfo: () => ({ sub: "u1", ...editorClaims }),
    });
    const tree = (label: string): ReactNode => (
      <OAuth2Provider client={client}>
        <span>{label}</span>
        <AuthorizationProbe />
      </OAuth2Provider>
    );
    let view!: ReturnType<typeof render>;
    await act(async () => {
      view = render(tree("first"));
    });
    for (const label of ["second", "third", "fourth"]) {
      await act(async () => {
        view.rerender(tree(label));
      });
    }
    expect(screen.getByTestId("can").textContent).toBe("true");
    expect(userInfoRequests.length).toBe(1);
  });

  it("answers everything false again once the DirectClient signs out", async () => {
    const { client } = signedInDirectClient({
      idTokenClaims: { sub: "u1" },
      userInfo: () => ({ sub: "u1", ...editorClaims }),
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("can").textContent).toBe("true");

    await act(async () => {
      await client.logout();
    });
    expect(screen.getByTestId("auth").textContent).toBe("false");
    expect(screen.getByTestId("can").textContent).toBe("false");
    expect(screen.getByTestId("org").textContent).toBe("false");
    expect(screen.getByTestId("role").textContent).toBe("false");
  });

  it("treats a role, permission or org role UserInfo omits as absent, whatever the ID token says", async () => {
    const { client } = signedInDirectClient({
      idTokenClaims: { sub: "u1", ...editorClaims },
      userInfo: () => ({ sub: "u1", org_id: "org-1", org_slug: "acme" }),
    });
    function OrgRoleProbe(): ReactNode {
      const authorization = useAuthorization();
      return (
        <span data-testid="org-role">
          {String(authorization.hasOrgRole("admin"))}
        </span>
      );
    }
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <AuthorizationProbe />
          <OrgRoleProbe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("org").textContent).toBe("true");
    expect(screen.getByTestId("role").textContent).toBe("false");
    expect(screen.getByTestId("can").textContent).toBe("false");
    expect(screen.getByTestId("org-role").textContent).toBe("false");
  });

  it("lets UserInfo's claims win over the ID token's", async () => {
    const { client } = signedInDirectClient({
      idTokenClaims: { sub: "u1", roles: ["viewer"], permissions: [] },
      userInfo: () => ({ sub: "u1", ...editorClaims }),
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("role").textContent).toBe("true");
    expect(screen.getByTestId("can").textContent).toBe("true");
  });

  it("answers nothing from the ID token while UserInfo is still pending", async () => {
    const client = createMockDirectClient({
      user: { sub: "u1", ...editorClaims },
    });
    const pending = Promise.withResolvers<Record<string, unknown>>();
    using _userInfo = vi
      .spyOn(client, "getUserInfo")
      .mockReturnValue(pending.promise);
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("user").textContent).toBe("u1");
    expect(
      screen.getByTestId("can").textContent,
      "a claim shown now would vanish if UserInfo omits it",
    ).toBe("false");
    expect(screen.getByTestId("role").textContent).toBe("false");

    await act(async () => {
      pending.resolve({ sub: "u1", roles: ["editor"] });
      await pending.promise;
    });
    expect(screen.getByTestId("role").textContent).toBe("true");
    expect(screen.getByTestId("can").textContent).toBe("false");
  });

  it("drops the previous client's UserInfo answer when the client prop changes", async () => {
    const first = createMockDirectClient({ user: { sub: "u1" } });
    using _firstUserInfo = vi
      .spyOn(first, "getUserInfo")
      .mockResolvedValue({ sub: "u1", ...editorClaims });
    const second = createMockDirectClient({
      isAuthenticated: true,
      user: null,
    });
    const tree = (client: typeof first): ReactNode => (
      <OAuth2Provider client={client}>
        <Probe />
        <AuthorizationProbe />
      </OAuth2Provider>
    );
    let view!: ReturnType<typeof render>;
    await act(async () => {
      view = render(tree(first));
    });
    expect(screen.getByTestId("role").textContent).toBe("true");

    act(() => view.rerender(tree(second)));
    expect(
      screen.getByTestId("role").textContent,
      "the first client's answer must go with the first client",
    ).toBe("false");
    await act(async () => {});
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("none");
    expect(screen.getByTestId("role").textContent).toBe("false");
    expect(screen.getByTestId("can").textContent).toBe("false");
    expect(screen.getByTestId("org").textContent).toBe("false");
  });

  it("never shows the next client a UserInfo answer the previous client receives mid-swap", async () => {
    const first = createMockDirectClient({ user: { sub: "u1" } });
    const firstAnswer = Promise.withResolvers<Record<string, unknown>>();
    using _firstUserInfo = vi
      .spyOn(first, "getUserInfo")
      .mockReturnValue(firstAnswer.promise);
    const second = createMockDirectClient({ user: { sub: "u1" } });
    using _secondUserInfo = vi
      .spyOn(second, "getUserInfo")
      .mockReturnValue(new Promise<Record<string, unknown>>(() => {}));
    const seeded = { isAuthenticated: true, user: { sub: "u1" } };
    const swapHeld = Promise.withResolvers<void>();
    let swapReleased = false;
    function HoldSwap(props: { client: typeof first }): ReactNode {
      if (props.client === second && !swapReleased) throw swapHeld.promise;
      return null;
    }
    const tree = (client: typeof first): ReactNode => (
      <OAuth2Provider client={client} initialState={seeded}>
        <AuthorizationProbe />
        <Suspense fallback={null}>
          <HoldSwap client={client} />
        </Suspense>
      </OAuth2Provider>
    );
    let view!: ReturnType<typeof render>;
    await act(async () => {
      view = render(tree(first));
    });
    expect(screen.getByTestId("role").textContent).toBe("false");

    await act(async () => {
      startTransition(() => view.rerender(tree(second)));
    });
    await act(async () => {
      firstAnswer.resolve({ sub: "u1", ...editorClaims });
      await firstAnswer.promise;
    });
    await act(async () => {
      swapReleased = true;
      swapHeld.resolve();
      await swapHeld.promise;
    });

    expect(_secondUserInfo).toHaveBeenCalled();
    expect(
      screen.getByTestId("role").textContent,
      "the first client's answer must never count for the second client",
    ).toBe("false");
    expect(screen.getByTestId("can").textContent).toBe("false");
  });

  it("discards a UserInfo answer whose sub is not the ID token's", async () => {
    const { client, userInfoRequests } = signedInDirectClient({
      idTokenClaims: { sub: "u1" },
      userInfo: () => ({ sub: "someone-else", ...editorClaims }),
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(userInfoRequests.length).toBe(1);
    expect(screen.getByTestId("can").textContent).toBe("false");
    expect(screen.getByTestId("role").textContent).toBe("false");
  });

  it("answers from the ID-token claims when UserInfo's sub is not the ID token's", async () => {
    const { client, userInfoRequests } = signedInDirectClient({
      idTokenClaims: {
        sub: "u1",
        roles: ["editor"],
        org_id: "org-1",
        org_slug: "acme",
      },
      userInfo: () => ({
        sub: "someone-else",
        roles: ["viewer"],
        permissions: ["posts:write"],
      }),
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(userInfoRequests.length).toBe(1);
    expect(
      screen.getByTestId("role").textContent,
      "the ID token's own role stands",
    ).toBe("true");
    expect(screen.getByTestId("org").textContent).toBe("true");
    expect(
      screen.getByTestId("can").textContent,
      "nothing from another subject's answer may count",
    ).toBe("false");
  });

  it("falls back to the ID-token claims when UserInfo fails", async () => {
    const { client, userInfoRequests } = signedInDirectClient({
      idTokenClaims: { sub: "u1", ...editorClaims },
      userInfo: () => new Response("down", { status: 503 }),
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(userInfoRequests.length).toBe(1);
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("can").textContent).toBe("true");
  });

  it("uses the ID-token claims of a DirectClient whose server has no UserInfo endpoint", async () => {
    const client = createMockDirectClient({
      user: { sub: "u1", ...editorClaims },
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("can").textContent).toBe("true");
    expect(screen.getByTestId("org").textContent).toBe("true");
  });

  it("reads a BffClient's authorization claims from its session", async () => {
    const client = createMockBffClient({
      user: { sub: "u1", ...editorClaims },
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("can").textContent).toBe("true");
    expect(screen.getByTestId("role").textContent).toBe("true");
  });

  it("drops the previous client's UserInfo answer when a server-seeded session outlives the client", async () => {
    const first = createMockDirectClient();
    using _firstUserInfo = vi
      .spyOn(first, "getUserInfo")
      .mockResolvedValue({ ...editorClaims });
    const second = createMockDirectClient();
    using _secondUserInfo = vi
      .spyOn(second, "getUserInfo")
      .mockReturnValue(new Promise(() => {}));
    const tree = (client: typeof first): ReactNode => (
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: null }}
      >
        <Probe />
        <AuthorizationProbe />
      </OAuth2Provider>
    );
    let view!: ReturnType<typeof render>;
    await act(async () => {
      view = render(tree(first));
    });
    expect(screen.getByTestId("role").textContent).toBe("true");

    await act(async () => {
      view.rerender(tree(second));
    });
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("none");
    expect(screen.getByTestId("role").textContent).toBe("false");
    expect(screen.getByTestId("can").textContent).toBe("false");
    expect(screen.getByTestId("org").textContent).toBe("false");
  });

  it("shows none of the previous user's claims once another user signs in with no sign-out", async () => {
    const client = createMockDirectClient({
      user: { sub: "u1", ...editorClaims },
    });
    const secondUserInfo = Promise.withResolvers<Record<string, unknown>>();
    using _userInfo = vi
      .spyOn(client, "getUserInfo")
      .mockResolvedValueOnce({ sub: "u1", ...editorClaims })
      .mockReturnValueOnce(secondUserInfo.promise);
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("can").textContent).toBe("true");

    const secondUser = Promise.withResolvers<{ sub: string } | null>();
    using _getUser = vi
      .spyOn(client, "getUser")
      .mockReturnValue(secondUser.promise);
    act(() => client.signIn({ sub: "u2" }));
    expect(
      screen.getByTestId("can").textContent,
      "the first user's claims must go the moment the second signs in",
    ).toBe("false");
    expect(screen.getByTestId("org").textContent).toBe("false");
    expect(screen.getByTestId("role").textContent).toBe("false");

    await act(async () => {
      secondUser.resolve({ sub: "u2" });
      await secondUser.promise;
    });
    expect(screen.getByTestId("user").textContent).toBe("u2");
    expect(screen.getByTestId("can").textContent).toBe("false");

    await act(async () => {
      secondUserInfo.resolve({ sub: "u2", roles: ["editor"] });
      await secondUserInfo.promise;
    });
    expect(screen.getByTestId("role").textContent).toBe("true");
    expect(screen.getByTestId("can").textContent).toBe("false");
  });

  it("drops a UserInfo answer that arrives after another user signed in", async () => {
    const client = createMockDirectClient({ user: { sub: "u1" } });
    const firstUserInfo = Promise.withResolvers<Record<string, unknown>>();
    using _userInfo = vi
      .spyOn(client, "getUserInfo")
      .mockReturnValueOnce(firstUserInfo.promise)
      .mockResolvedValueOnce({ sub: "u2" });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    await act(async () => {
      client.signIn({ sub: "u2" });
    });
    expect(screen.getByTestId("user").textContent).toBe("u2");

    await act(async () => {
      firstUserInfo.resolve({ ...editorClaims });
      await firstUserInfo.promise;
    });
    expect(screen.getByTestId("can").textContent).toBe("false");
    expect(screen.getByTestId("role").textContent).toBe("false");
  });

  it("drops a UserInfo answer that arrives after sign-out", async () => {
    const client = createMockDirectClient({ user: { sub: "u1" } });
    const pending = Promise.withResolvers<Record<string, unknown>>();
    using _userInfo = vi
      .spyOn(client, "getUserInfo")
      .mockReturnValue(pending.promise);
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    act(() => client.signOut());
    await act(async () => {
      pending.resolve({ ...editorClaims });
      await pending.promise;
    });
    expect(screen.getByTestId("can").textContent).toBe("false");
  });

  it("waits for a usable access token before reading UserInfo", async () => {
    const client = createMockDirectClient({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    using userInfo = vi
      .spyOn(client, "getUserInfo")
      .mockResolvedValue({ sub: "u1", ...editorClaims });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <AuthorizationProbe />
        </OAuth2Provider>,
      );
    });
    expect(
      userInfo,
      "reading UserInfo here would start a refresh of its own",
    ).not.toHaveBeenCalled();

    await act(async () => {
      client.refreshTokens(120);
    });
    expect(userInfo).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("can").textContent).toBe("true");
  });
});

describe("MockOAuth2Provider + useOAuth2", () => {
  it("derives its initial state from the client when no state is passed", () => {
    const client = createMockOAuth2Client({
      isAuthenticated: true,
      user: { sub: "u1" },
    });
    render(
      <MockOAuth2Provider client={client}>
        <Probe />
      </MockOAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("u1");
  });

  it("lets an explicit state override the client, user: null included", () => {
    const client = createMockOAuth2Client({
      isAuthenticated: true,
      user: { sub: "u1" },
    });
    render(
      <MockOAuth2Provider
        client={client}
        state={{ isAuthenticated: false, user: null }}
      >
        <Probe />
      </MockOAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("false");
    expect(
      screen.getByTestId("user").textContent,
      "an explicit null must override the client's user, not fall back to it",
    ).toBe("none");
  });

  it("reports signed out for a client built unauthenticated", () => {
    const client = createMockOAuth2Client();
    render(
      <MockOAuth2Provider client={client}>
        <Probe />
      </MockOAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("false");
    expect(screen.getByTestId("user").textContent).toBe("none");
  });

  it("initialState is a construction snapshot, not live client state", () => {
    const client = createMockOAuth2Client();
    client.signIn({ sub: "later" });
    expect(client.initialState).toStrictEqual({
      isAuthenticated: false,
      user: null,
    });
  });

  it("keeps the construction snapshot when the client signs out later", () => {
    const client = createMockOAuth2Client({ user: { sub: "u1" } });
    render(
      <MockOAuth2Provider client={client}>
        <Probe />
      </MockOAuth2Provider>,
    );
    act(() => client.signOut());
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("u1");
  });

  it("re-renders when client.signIn / signOut emit events", async () => {
    const client = createMockOAuth2Client();
    function Wrapper(): ReactNode {
      const { isAuthenticated, login } = useOAuth2();
      return (
        <div>
          <span data-testid="auth">{String(isAuthenticated)}</span>
          <button type="button" onClick={() => login()}>
            login
          </button>
        </div>
      );
    }
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <Wrapper />
      </OAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("false");
    await act(async () => {
      client.signIn({ sub: "u2" });
    });
    expect(screen.getByTestId("auth").textContent).toBe("true");
    act(() => client.signOut());
    expect(screen.getByTestId("auth").textContent).toBe("false");
  });

  it("populates user after an authenticated event", async () => {
    const client = createMockOAuth2Client();
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <Probe />
      </OAuth2Provider>,
    );
    expect(screen.getByTestId("user").textContent).toBe("none");
    await act(async () => {
      client.signIn({ sub: "u-pub" });
    });
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("u-pub");
  });

  it("keeps the newer sign-in's claims when a second sign-in follows with no sign-out", async () => {
    const client = createMockOAuth2Client();
    const first = Promise.withResolvers<{ sub: string } | null>();
    const second = Promise.withResolvers<{ sub: string } | null>();
    using _getUser = vi
      .spyOn(client, "getUser")
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise);
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <Probe />
      </OAuth2Provider>,
    );
    act(() => client.signIn({ sub: "u-old" }));
    act(() => client.signIn({ sub: "u-new" }));
    await act(async () => {
      second.resolve({ sub: "u-new" });
      await second.promise;
    });
    await act(async () => {
      first.resolve({ sub: "u-old" });
      await first.promise;
    });
    expect(screen.getByTestId("user").textContent).toBe("u-new");
  });

  it("hides the previous user's claims while a second sign-in's lookup is pending", async () => {
    const client = createMockOAuth2Client({ user: { sub: "u-first" } });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("user").textContent).toBe("u-first");

    const lookup = Promise.withResolvers<{ sub: string } | null>();
    using _getUser = vi
      .spyOn(client, "getUser")
      .mockReturnValue(lookup.promise);
    act(() => client.signIn({ sub: "u-second" }));
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(
      screen.getByTestId("user").textContent,
      "the first user's claims must not stand in for the second user's",
    ).toBe("none");

    await act(async () => {
      lookup.resolve({ sub: "u-second" });
      await lookup.promise;
    });
    expect(screen.getByTestId("user").textContent).toBe("u-second");
  });

  it("hides the previous client's session while the new client's probe is pending", async () => {
    const first = createMockOAuth2Client({ user: { sub: "u-first" } });
    const second = createMockOAuth2Client({ user: { sub: "u-second" } });
    const probe =
      Promise.withResolvers<Awaited<ReturnType<typeof second.getSession>>>();
    using _getSession = vi
      .spyOn(second, "getSession")
      .mockReturnValue(probe.promise);
    const tree = (client: typeof first): ReactNode => (
      <OAuth2Provider client={client}>
        <Probe />
      </OAuth2Provider>
    );
    let view!: ReturnType<typeof render>;
    await act(async () => {
      view = render(tree(first));
    });
    expect(screen.getByTestId("user").textContent).toBe("u-first");

    act(() => view.rerender(tree(second)));
    expect(screen.getByTestId("user").textContent).toBe("none");
    expect(screen.getByTestId("auth").textContent).toBe("false");
    expect(screen.getByTestId("loading").textContent).toBe("true");

    await act(async () => {
      probe.resolve({
        isAuthenticated: true,
        user: { sub: "u-second" },
        sessionExpiresIn: null,
        logoutUrl: null,
      });
      await probe.promise;
    });
    expect(screen.getByTestId("user").textContent).toBe("u-second");
    expect(screen.getByTestId("loading").textContent).toBe("false");
  });

  it("re-seeds from initialState when the client prop changes", async () => {
    const first = createMockOAuth2Client();
    const second = createMockOAuth2Client();
    const tree = (client: typeof first): ReactNode => (
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: { sub: "u-seeded" } }}
      >
        <Probe />
      </OAuth2Provider>
    );
    const view = render(tree(first));
    await act(async () => {
      first.signIn({ sub: "u-first" });
    });
    expect(screen.getByTestId("user").textContent).toBe("u-first");

    act(() => view.rerender(tree(second)));
    expect(screen.getByTestId("user").textContent).toBe("u-seeded");
    expect(screen.getByTestId("loading").textContent).toBe("false");
  });

  it("shows the user once an on-demand refresh revives a reloaded session", async () => {
    const refresh = new MemoryRefreshTokenStorage();
    await refresh.set(new Secret("rt-1"));
    const key = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const segment = (value: unknown) =>
      Buffer.from(JSON.stringify(value)).toString("base64url");
    const input = `${segment({ alg: "ES256" })}.${segment({
      iss: "http://localhost",
      sub: "u-reloaded",
      aud: "spa",
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 3600,
    })}`;
    const idToken = `${input}.${nodeSign("sha256", Buffer.from(input), {
      key: key.privateKey,
      dsaEncoding: "ieee-p1363",
    }).toString("base64url")}`;
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: "http://localhost/token" },
      idTokenKeys: { keys: [key.publicKey.export({ format: "jwk" })] },
      expectedIssuer: "http://localhost",
      tokenStorage: new MemoryTokenStorage(),
      refreshTokenStorage: refresh,
      fetch: (() =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "at-2",
              token_type: "Bearer",
              expires_in: 3600,
              refresh_token: "rt-2",
              id_token: idToken,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        )) as typeof fetch,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("none");

    await act(async () => {
      await client.getAccessToken();
    });
    expect(screen.getByTestId("user").textContent).toBe("u-reloaded");
  });

  it("drops claims that resolve after the session signed out", async () => {
    const client = createMockOAuth2Client();
    const pending = Promise.withResolvers<{ sub: string } | null>();
    using _getUser = vi
      .spyOn(client, "getUser")
      .mockReturnValue(pending.promise);
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <Probe />
      </OAuth2Provider>,
    );
    act(() => client.signIn({ sub: "u-stale" }));
    act(() => client.signOut());
    await act(async () => {
      pending.resolve({ sub: "u-stale" });
      await pending.promise;
    });
    expect(screen.getByTestId("auth").textContent).toBe("false");
    expect(screen.getByTestId("user").textContent).toBe("none");
  });

  it("keeps the newer sign-in's claims when an older lookup resolves last", async () => {
    const client = createMockOAuth2Client();
    const first = Promise.withResolvers<{ sub: string } | null>();
    const second = Promise.withResolvers<{ sub: string } | null>();
    using _getUser = vi
      .spyOn(client, "getUser")
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise);
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <Probe />
      </OAuth2Provider>,
    );
    act(() => client.signIn({ sub: "u-old" }));
    act(() => client.signOut());
    act(() => client.signIn({ sub: "u-new" }));
    await act(async () => {
      second.resolve({ sub: "u-new" });
      await second.promise;
    });
    await act(async () => {
      first.resolve({ sub: "u-old" });
      await first.promise;
    });
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("u-new");
  });

  it("OAuth2Provider probes getSession and exposes logoutUrl", async () => {
    const client = createMockOAuth2Client({
      isAuthenticated: true,
      user: { sub: "u-bff" },
    });
    function Show(): ReactNode {
      const { isAuthenticated, logoutUrl } = useOAuth2();
      return (
        <div>
          <span data-testid="auth">{String(isAuthenticated)}</span>
          <span data-testid="logout">{logoutUrl ?? "none"}</span>
        </div>
      );
    }
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Show />
        </OAuth2Provider>,
      );
    });
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("logout").textContent).toBe("/auth/logout");
  });

  it("throws a clear error when used outside any provider", () => {
    function ConsumerOutsideProvider(): ReactNode {
      useOAuth2();
      return null;
    }
    let caught: unknown;
    try {
      render(<ConsumerOutsideProvider />);
    } catch (err) {
      caught = err;
    }
    expect(caught instanceof Error).toStrictEqual(true);
    expect((caught as Error).message.includes("OAuth2Provider")).toStrictEqual(
      true,
    );
  });

  it("useDirectClient rejects a client that is not a DirectClient", () => {
    const client = createMockOAuth2Client();
    function Caller(): ReactNode {
      let err: string | undefined;
      try {
        useDirectClient();
      } catch (e) {
        err = (e as Error).message;
      }
      return <span data-testid="err">{err ?? "no error"}</span>;
    }
    render(
      <MockOAuth2Provider client={client}>
        <Caller />
      </MockOAuth2Provider>,
    );
    expect(
      screen.getByTestId("err").textContent?.includes("DirectClient"),
    ).toStrictEqual(true);
  });

  it("useBffClient returns the provider's BffClient", () => {
    const client = createMockBffClient();
    let resolved: unknown;
    function Caller(): ReactNode {
      resolved = useBffClient();
      return null;
    }
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <Caller />
      </OAuth2Provider>,
    );
    expect(resolved === client).toStrictEqual(true);
  });

  it("useBffClient rejects a client that is not a BffClient", () => {
    const client = createMockOAuth2Client();
    function Caller(): ReactNode {
      let err: string | undefined;
      try {
        useBffClient();
      } catch (e) {
        err = (e as Error).message;
      }
      return <span data-testid="err">{err ?? "no error"}</span>;
    }
    render(
      <MockOAuth2Provider client={client}>
        <Caller />
      </MockOAuth2Provider>,
    );
    expect(
      screen.getByTestId("err").textContent?.includes("BffClient"),
    ).toStrictEqual(true);
  });
});

describe("narrowing hooks", () => {
  it("useDirectClient returns the provider's DirectClient", () => {
    const client = createMockDirectClient();
    let resolved: unknown;
    function Caller(): ReactNode {
      resolved = useDirectClient();
      return null;
    }
    render(
      <MockOAuth2Provider client={client}>
        <Caller />
      </MockOAuth2Provider>,
    );
    assert(resolved === client, "the hook must hand back the same instance");
  });

  it("exposes getAccessToken through the narrowed DirectClient", async () => {
    const client = createMockDirectClient({ user: { sub: "u1" } });
    let token: string | undefined;
    function Caller(): ReactNode {
      const direct = useDirectClient();
      void direct.getAccessToken().then((value) => {
        token = value.expose();
      });
      return null;
    }
    await act(async () => {
      render(
        <MockOAuth2Provider client={client}>
          <Caller />
        </MockOAuth2Provider>,
      );
    });
    expect(token).toBe("mock-access-token");
  });

  it("exposes loginContinuation through the narrowed BffClient", () => {
    const client = createMockBffClient();
    function Caller(): ReactNode {
      return (
        <span data-testid="href">{useBffClient().loginContinuation("/x")}</span>
      );
    }
    render(
      <MockOAuth2Provider client={client}>
        <Caller />
      </MockOAuth2Provider>,
    );
    expect(screen.getByTestId("href").textContent).toBe(
      "/auth/login?return_to=%2Fx",
    );
  });
});

describe("OAuth2Callback", () => {
  it("renders its fallback when the provider holds the wrong client", async () => {
    const client = createMockBffClient();
    await act(async () => {
      render(
        <MockOAuth2Provider client={client}>
          <OAuth2Callback
            fallback={(error) => <span data-testid="err">{error.message}</span>}
          />
        </MockOAuth2Provider>,
      );
    });
    expect(
      screen.getByTestId("err").textContent?.includes("DirectClient"),
      "the wrong-client error must reach `fallback`, not escape as a throw",
    ).toStrictEqual(true);
  });
});

describe("OAuth2Callback defaults", () => {
  it("shows the error message in a <pre> when no fallback is given", async () => {
    await act(async () => {
      render(
        <MockOAuth2Provider client={createMockBffClient()}>
          <OAuth2Callback />
        </MockOAuth2Provider>,
      );
    });

    const message = document.querySelector("pre");
    assert(message, "the default fallback must render a <pre>");
    expect(message.textContent).toContain("DirectClient");
  });

  it("replaces the history entry with returnTo once the exchange succeeds", async () => {
    const client = new DirectClient({
      clientId: "spa",
      endpoints: {
        authorization: "https://idp.test/authorize",
        token: "https://idp.test/token",
      },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
    });
    using _exchange = vi
      .spyOn(client, "handleAuthorizationCallback")
      .mockResolvedValue({ returnTo: "/dashboard" } as Awaited<
        ReturnType<DirectClient["handleAuthorizationCallback"]>
      >);
    const originalHref = window.location.href;
    try {
      await act(async () => {
        render(
          <OAuth2Provider client={client} initialState={{ isLoading: false }}>
            <OAuth2Callback />
          </OAuth2Provider>,
        );
      });

      expect(window.location.pathname).toBe("/dashboard");
    } finally {
      window.history.replaceState(null, "", originalHref);
    }
  });

  it.each([
    ["//evil.example/x", "/"],
    ["/\\evil.example", "/"],
    ["https://evil.example/", "/"],
    ["javascript:alert(document.domain)", "/"],
    [
      "/reports/2026?tab=open&sort=desc#row-4",
      "/reports/2026?tab=open&sort=desc#row-4",
    ],
  ])(
    "hands onNavigate a callback returnTo of %s as %s",
    async (returnTo, expected) => {
      const client = new DirectClient({
        clientId: "spa",
        endpoints: {
          authorization: "https://idp.test/authorize",
          token: "https://idp.test/token",
        },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
      });
      using _exchange = vi
        .spyOn(client, "handleAuthorizationCallback")
        .mockResolvedValue({ returnTo } as Awaited<
          ReturnType<DirectClient["handleAuthorizationCallback"]>
        >);
      const onNavigate = vi.fn();
      await act(async () => {
        render(
          <OAuth2Provider client={client} initialState={{ isLoading: false }}>
            <OAuth2Callback onNavigate={onNavigate} />
          </OAuth2Provider>,
        );
      });
      expect(onNavigate.mock.calls).toStrictEqual([[expected]]);
    },
  );
});

describe("OAuth2Provider renew timer", () => {
  it("arms from the mount probe and renews before expiry", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 120,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    expect(client.renewCount).toBe(0);

    await act(async () => {
      await time.tickAsync(91_000);
    });
    expect(client.renewCount, "the timer must fire once armed").toBe(1);
  });

  it("re-arms after a renew so the session keeps refreshing", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 120,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });

    for (const expected of [1, 2, 3]) {
      await act(async () => {
        await time.tickAsync(91_000);
      });
      expect(client.renewCount, "each renew must schedule the next one").toBe(
        expected,
      );
    }
  });

  it("arms after an interactive login, whose event carries the expiry", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({ sessionExpiresIn: 120 });
    await act(async () => {
      render(
        <OAuth2Provider client={client} initialState={{ user: null }}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    expect(client.renewCount).toBe(0);

    await act(async () => {
      client.signIn({ sub: "u-login" });
    });
    await act(async () => {
      await time.tickAsync(91_000);
    });
    expect(
      client.renewCount,
      "the authenticated event carries accessTokenExpiresAt; the timer must use it",
    ).toBe(1);
  });

  it("re-arms off a token_refreshed event", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({ user: { sub: "u1" } });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    expect(client.renewCount, "no expiry means no timer").toBe(0);

    await act(async () => {
      client.refreshTokens(120);
    });
    await act(async () => {
      await time.tickAsync(91_000);
    });
    expect(client.renewCount).toBe(1);
  });

  it("schedules nothing while signed out", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({ sessionExpiresIn: 120 });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    await act(async () => {
      await time.tickAsync(600_000);
    });
    expect(client.renewCount).toBe(0);
  });

  it("stops renewing after logout", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 120,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    await act(async () => {
      await time.tickAsync(91_000);
    });
    expect(client.renewCount).toBe(1);

    await act(async () => {
      client.signOut();
    });
    await act(async () => {
      await time.tickAsync(600_000);
    });
    expect(client.renewCount, "a signed-out session must not renew").toBe(1);
  });

  it("arms an immediate renew for an expired but revivable session", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    expect(client.renewCount).toBe(0);

    await act(async () => {
      await time.tickAsync(6_000);
    });
    expect(
      client.renewCount,
      "sessionExpiresIn 0 means renew now, not never",
    ).toBe(1);
  });

  it("backs off from 5 s to a 5 min cap while renewals keep reporting an expired token", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });

    const times = await renewTimesOver(time, client, 3_600_000);

    expect(
      times.length,
      "a signed-in tab with an expired token must not probe every 5 s",
    ).toBe(16);
    expect(times).toStrictEqual(
      [
        5, 15, 35, 75, 155, 315, 615, 915, 1215, 1515, 1815, 2115, 2415, 2715,
        3015, 3315,
      ].map((seconds) => seconds * 1_000),
    );
    expect(screen.getByTestId("auth").textContent).toBe("true");
  });

  it("restarts the backoff once a renewal reports a fresh expiry", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    const start = time.now;
    const times: number[] = [];
    const renew = client.renewSession.bind(client);
    using _renew = vi.spyOn(client, "renewSession").mockImplementation(() => {
      times.push((time.now - start) / 1_000);
      if (times.length === 4) client.setSessionExpiresIn(120);
      if (times.length === 5) client.setSessionExpiresIn(0);
      return renew();
    });
    for (let elapsed = 0; elapsed < 200; elapsed++) {
      await act(async () => {
        await time.tickAsync(1_000);
      });
    }

    expect(
      times,
      "the fresh expiry schedules a pre-expiry renew, and the next expired " +
        "report backs off from the start again",
    ).toStrictEqual([5, 15, 35, 75, 165, 175, 195]);
  });

  it("restarts the backoff after a token_refreshed event", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    for (let elapsed = 0; elapsed < 320; elapsed++) {
      await act(async () => {
        await time.tickAsync(1_000);
      });
    }
    expect(client.renewCount, "probes at 5, 15, 35, 75, 155 and 315 s").toBe(6);

    await act(async () => {
      client.refreshTokens(120);
    });
    client.setSessionExpiresIn(0);
    const times = await renewTimesOver(time, client, 110_000);

    expect(
      times,
      "the refreshed token renews before expiry, then backs off from 10 s",
    ).toStrictEqual([90_000, 100_000]);
  });

  it("backs off while every renewal fails", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    const start = time.now;
    const times: number[] = [];
    using _renew = vi.spyOn(client, "renewSession").mockImplementation(() => {
      times.push(time.now - start);
      return Promise.reject(new Error("session endpoint unreachable"));
    });
    for (let elapsed = 0; elapsed < 160; elapsed++) {
      await act(async () => {
        await time.tickAsync(1_000);
      });
    }

    expect(times).toStrictEqual(
      [5, 15, 35, 75, 155].map((seconds) => seconds * 1_000),
    );
    expect(screen.getByTestId("auth").textContent).toBe("true");
  });

  it("starts the backoff from 5 s for a session signed in after a sign-out", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    for (let elapsed = 0; elapsed < 620; elapsed++) {
      await act(async () => {
        await time.tickAsync(1_000);
      });
    }
    expect(
      client.renewCount,
      "probes at 5, 15, 35, 75, 155, 315 and 615 s reach the cap",
    ).toBe(7);

    await act(async () => {
      client.signOut();
    });
    await act(async () => {
      client.signIn({ sub: "u2" });
    });
    const times = await renewTimesOver(time, client, 10_000);

    expect(
      times,
      "a new session must not inherit the last one's backoff",
    ).toStrictEqual([5_000]);
  });

  it("starts the backoff from 5 s for the next client after a client swap", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const seeded = {
      isAuthenticated: true,
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    };
    const first = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    const second = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    const tree = (client: typeof first): ReactNode => (
      <OAuth2Provider client={client} initialState={seeded}>
        <Probe />
      </OAuth2Provider>
    );
    let view!: ReturnType<typeof render>;
    await act(async () => {
      view = render(tree(first));
    });
    for (let elapsed = 0; elapsed < 620; elapsed++) {
      await act(async () => {
        await time.tickAsync(1_000);
      });
    }
    expect(first.renewCount, "the first client reaches the 5 min cap").toBe(7);

    await act(async () => {
      view.rerender(tree(second));
    });
    const times = await renewTimesOver(time, second, 10_000);

    expect(
      times,
      "a new client must not inherit the last client's backoff",
    ).toStrictEqual([5_000]);
  });

  it("keeps renewing at the floor while short-lived tokens keep refreshing", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 20,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });

    const times = await renewTimesOver(time, client, 60_000);

    expect(
      times,
      "each renewal reports a later expiry, so none of them counts as stale",
    ).toStrictEqual(
      [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60].map(
        (seconds) => seconds * 1_000,
      ),
    );
  });

  it("never renews sooner than 5 s, whatever the jitter draws", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0.999);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 20,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });

    await act(async () => {
      await time.tickAsync(4_999);
    });
    expect(
      client.renewCount,
      "the jitter must not carry a renew under the 5 s floor",
    ).toBe(0);
    await act(async () => {
      await time.tickAsync(1);
    });
    expect(client.renewCount).toBe(1);
  });

  it("still jitters a pre-expiry renew that is clear of the floor", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0.5);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 130,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });

    await act(async () => {
      await time.tickAsync(94_999);
    });
    expect(client.renewCount).toBe(0);
    await act(async () => {
      await time.tickAsync(1);
    });
    expect(client.renewCount, "100 s less a 5% draw is 95 s").toBe(1);
  });

  it("waits the longest delay a timer can hold for an expiry beyond it, instead of renewing at once", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 3_000_000,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });

    await act(async () => {
      await time.tickAsync(2_147_483_646);
    });
    expect(
      client.renewCount,
      "a delay past 2^31-1 ms overflows the timer and fires immediately",
    ).toBe(0);
    await act(async () => {
      await time.tickAsync(1);
    });
    expect(client.renewCount).toBe(1);
  });

  it("counts a renewal whose expiry is only 0.5 s later as stale", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 40,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    client.setSessionExpiresIn(30.5);

    const times = await renewTimesOver(time, client, 20_000);

    expect(
      times,
      "an expiry that moved by less than the 1 s rounding tolerance is the " +
        "same token, so the next renew backs off 10 s instead of 5 s",
    ).toStrictEqual([10_000, 20_000]);
  });

  it("measures a new session's renewals against its own expiry, not the signed-out session's", async () => {
    using time = new FakeTime();
    using _random = vi.spyOn(Math, "random").mockReturnValue(0);
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 120,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    await act(async () => {
      await time.tickAsync(10_000);
    });
    await act(async () => {
      client.signOut();
    });
    await act(async () => {
      client.signIn({ sub: "u2" });
    });
    client.setSessionExpiresIn(30);

    const times = await renewTimesOver(time, client, 100_000);

    expect(
      times,
      "the first renew reports the expiry the session already had, so it " +
        "is stale and the next one backs off 10 s rather than running at 5 s",
    ).toStrictEqual([90_000, 100_000]);
  });

  it("stops renewing once a renewal reports no expiry", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 0,
    });
    await act(async () => {
      render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      );
    });
    client.setSessionExpiresIn(null);

    const times = await renewTimesOver(time, client, 600_000);

    expect(times, "an unknown expiry schedules nothing").toHaveLength(1);
    expect(screen.getByTestId("auth").textContent).toBe("true");
  });

  it("clears its timer on unmount", async () => {
    using time = new FakeTime();
    const client = createMockOAuth2Client({
      user: { sub: "u1" },
      sessionExpiresIn: 120,
    });
    let unmount = () => {};
    await act(async () => {
      unmount = render(
        <OAuth2Provider client={client}>
          <Probe />
        </OAuth2Provider>,
      ).unmount;
    });
    act(() => unmount());
    await act(async () => {
      await time.tickAsync(600_000);
    });
    expect(client.renewCount).toBe(0);
  });
});

describe("RequireAuth", () => {
  it("renders fallback while unauthenticated and children once signed in", async () => {
    const client = createMockOAuth2Client();
    using _login = vi
      .spyOn(client, "login")
      .mockImplementation(() => Promise.resolve({ url: "" }));
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <RequireAuth fallback={<span data-testid="fallback">loading</span>}>
          <span data-testid="protected">secret</span>
        </RequireAuth>
      </OAuth2Provider>,
    );
    expect(screen.getByTestId("fallback").textContent).toBe("loading");
    await act(async () => {
      client.signIn({ sub: "u3" });
    });
    expect(screen.getByTestId("protected").textContent).toBe("secret");
  });

  it("starts a login under MockOAuth2Provider, which tracks no logout", async () => {
    const client = createMockOAuth2Client();
    using loginSpy = vi
      .spyOn(client, "login")
      .mockImplementation(() => Promise.resolve({ url: "" }));
    render(
      <MockOAuth2Provider client={client}>
        <RequireAuth>
          <span>secret</span>
        </RequireAuth>
      </MockOAuth2Provider>,
    );
    await act(async () => {});
    expect(loginSpy).toHaveBeenCalledWith({ returnTo: "/" });
  });

  async function returnToRequireAuthSends(
    props: { returnTo?: string } = {},
  ): Promise<unknown> {
    const client = createMockOAuth2Client();
    using loginStub = vi
      .spyOn(client, "login")
      .mockImplementation(() => Promise.resolve({ url: "" }));
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <RequireAuth {...props}>
          <span>secret</span>
        </RequireAuth>
      </OAuth2Provider>,
    );
    await act(async () => {});
    return (loginStub.mock.calls[0]?.[0] as { returnTo?: string } | undefined)
      ?.returnTo;
  }

  it("sends / for a page served at a path that reads as another host", async () => {
    const originalHref = window.location.href;
    window.history.replaceState(
      null,
      "",
      `${window.location.origin}//evil.example/x?y=1`,
    );
    try {
      expect(window.location.pathname).toBe("//evil.example/x");
      expect(await returnToRequireAuthSends()).toBe("/");
    } finally {
      window.history.replaceState(null, "", originalHref);
    }
  });

  it.each([
    "//evil.example/x",
    "/\\evil.example",
    "https://evil.example/",
    "javascript:alert(document.domain)",
  ])("sends / for an explicit off-site returnTo of %s", async (returnTo) => {
    expect(await returnToRequireAuthSends({ returnTo })).toBe("/");
  });

  it("sends an in-app returnTo with its query and hash unchanged", async () => {
    const returnTo = "/reports/2026?tab=open&sort=desc#row-4";
    expect(await returnToRequireAuthSends({ returnTo })).toBe(returnTo);
  });

  it("calls login with the current path as returnTo when unauthenticated", async () => {
    const client = createMockOAuth2Client();
    using loginStub = vi
      .spyOn(client, "login")
      .mockImplementation(() => Promise.resolve({ url: "" }));
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <RequireAuth>
          <span>secret</span>
        </RequireAuth>
      </OAuth2Provider>,
    );
    await act(async () => {});
    expect(loginStub.mock.calls.length).toBeGreaterThanOrEqual(1);
    expect(
      (loginStub.mock.calls[0]?.[0] as { returnTo?: string } | undefined)
        ?.returnTo,
    ).toBe("/");
  });

  function SignOut(props: { returnTo?: string }): ReactNode {
    const { logout } = useOAuth2();
    return (
      <button
        type="button"
        onClick={() => {
          logout({ returnTo: props.returnTo }).catch(() => {});
        }}
      >
        sign out
      </button>
    );
  }

  it("lets a logout from a protected page reach the logout destination", async () => {
    using location = stubLocation();
    const client = new BffClient({
      endpoints: { baseUrl: "https://app.test" },
    });
    using loginSpy = vi.spyOn(client, "login");
    render(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: { sub: "u1" } }}
      >
        <RequireAuth fallback={<span data-testid="fallback">bye</span>}>
          <SignOut returnTo="/" />
        </RequireAuth>
      </OAuth2Provider>,
    );

    await act(async () => {
      screen.getByRole("button", { name: "sign out" }).click();
    });

    expect(
      loginSpy,
      "RequireAuth must not start a login over a logout in flight",
    ).not.toHaveBeenCalled();
    expect(location.assigned).toStrictEqual([
      "https://app.test/auth/logout?return_to=%2F",
    ]);
    expect(screen.getByTestId("fallback").textContent).toBe("bye");
  });

  it("starts a login after a logout that needs no redirect", async () => {
    using location = stubLocation();
    const client = createMockOAuth2Client({ user: { sub: "u1" } });
    using loginSpy = vi.spyOn(client, "login");
    render(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: { sub: "u1" } }}
      >
        <RequireAuth>
          <SignOut />
        </RequireAuth>
      </OAuth2Provider>,
    );

    await act(async () => {
      screen.getByRole("button", { name: "sign out" }).click();
    });

    expect(
      loginSpy,
      "a logout that stays on the page leaves it signed out and protected",
    ).toHaveBeenCalledWith({ returnTo: "/account" });
    expect(location.assigned).toStrictEqual(["mock://login"]);
  });

  it("starts a login after a logout that fails", async () => {
    using location = stubLocation();
    const client = createMockOAuth2Client({ user: { sub: "u1" } });
    using _logout = vi.spyOn(client, "logout").mockImplementation(() => {
      client.signOut();
      return Promise.reject(new Error("end-session discovery failed"));
    });
    render(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: { sub: "u1" } }}
      >
        <RequireAuth>
          <SignOut />
        </RequireAuth>
      </OAuth2Provider>,
    );

    await act(async () => {
      screen.getByRole("button", { name: "sign out" }).click();
    });

    expect(location.assigned).toStrictEqual(["mock://login"]);
  });

  it("starts a login when the back-forward cache restores the page after a logout", async () => {
    using location = stubLocation();
    const client = new BffClient({
      endpoints: { baseUrl: "https://app.test" },
    });
    render(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: { sub: "u1" } }}
      >
        <RequireAuth>
          <SignOut />
        </RequireAuth>
      </OAuth2Provider>,
    );
    await act(async () => {
      screen.getByRole("button", { name: "sign out" }).click();
    });
    expect(location.assigned).toStrictEqual(["https://app.test/auth/logout"]);

    await act(async () => {
      window.dispatchEvent(
        new PageTransitionEvent("pageshow", { persisted: true }),
      );
    });

    expect(location.assigned).toStrictEqual([
      "https://app.test/auth/logout",
      "https://app.test/auth/login?return_to=%2Faccount",
    ]);
  });

  it("keeps waiting on a logout through a pageshow that is not a cache restore", async () => {
    using location = stubLocation();
    const client = new BffClient({
      endpoints: { baseUrl: "https://app.test" },
    });
    using loginSpy = vi.spyOn(client, "login");
    render(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: { sub: "u1" } }}
      >
        <RequireAuth>
          <SignOut />
        </RequireAuth>
      </OAuth2Provider>,
    );
    await act(async () => {
      screen.getByRole("button", { name: "sign out" }).click();
    });

    await act(async () => {
      window.dispatchEvent(
        new PageTransitionEvent("pageshow", { persisted: false }),
      );
    });

    expect(loginSpy).not.toHaveBeenCalled();
    expect(location.assigned).toStrictEqual(["https://app.test/auth/logout"]);
  });
});

describe("useOAuth2 navigation", () => {
  it("login() navigates the browser to the returned url", async () => {
    const client = createMockOAuth2Client();
    const assigned: string[] = [];
    const realLocation = window.location;
    Object.defineProperty(window, "location", {
      configurable: true,
      value: {
        origin: realLocation.origin,
        pathname: "/",
        search: "",
        assign: (url: string) => assigned.push(url),
      },
    });
    try {
      let doLogin: () => void = () => {};
      const Caller = (): ReactNode => {
        const { login } = useOAuth2();
        doLogin = () => void login();
        return null;
      };
      render(
        <OAuth2Provider client={client} initialState={{ user: null }}>
          <Caller />
        </OAuth2Provider>,
      );
      await act(async () => {
        doLogin();
      });
      expect(assigned).toStrictEqual(["mock://login"]);
    } finally {
      Object.defineProperty(window, "location", {
        configurable: true,
        value: realLocation,
      });
    }
  });

  it("logout() navigates the browser to the returned url", async () => {
    const client = createMockOAuth2Client();
    using _logout = vi
      .spyOn(client, "logout")
      .mockResolvedValue({ url: "https://idp.test/end-session" });
    const assigned: string[] = [];
    const realLocation = window.location;
    Object.defineProperty(window, "location", {
      configurable: true,
      value: {
        origin: realLocation.origin,
        pathname: "/",
        search: "",
        assign: (url: string) => assigned.push(url),
      },
    });
    try {
      let doLogout: () => void = () => {};
      const Caller = (): ReactNode => {
        const { logout } = useOAuth2();
        doLogout = () => void logout();
        return null;
      };
      render(
        <OAuth2Provider client={client} initialState={{ user: null }}>
          <Caller />
        </OAuth2Provider>,
      );
      await act(async () => {
        doLogout();
      });
      expect(assigned).toStrictEqual(["https://idp.test/end-session"]);
    } finally {
      Object.defineProperty(window, "location", {
        configurable: true,
        value: realLocation,
      });
    }
  });
});

describe("DirectClient default authorizationParams under React", () => {
  function audienceClient(): DirectClient {
    return new DirectClient({
      clientId: "spa",
      redirectUri: "http://localhost/callback",
      endpoints: {
        authorization: "http://localhost/authorize",
        token: "http://localhost/token",
      },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      authorizationParams: { audience: "https://api.example" },
    });
  }

  it("RequireAuth sends them on the sign-in it starts", async () => {
    using location = stubLocation();
    const client = audienceClient();
    using login = vi.spyOn(client, "login");
    render(
      <OAuth2Provider client={client} initialState={{ user: null }}>
        <RequireAuth>
          <span>secret</span>
        </RequireAuth>
      </OAuth2Provider>,
    );
    await act(async () => {
      await login.mock.results[0]?.value;
    });
    expect(login).toHaveBeenCalledTimes(1);
    expect(location.assigned.length).toBe(1);
    const authorize = new URL(location.assigned[0]!);
    expect(authorize.searchParams.get("audience")).toBe("https://api.example");
    expect(authorize.searchParams.get("client_id")).toBe("spa");
  });

  it("useOAuth2().login() sends them", async () => {
    using location = stubLocation();
    let doLogin: () => Promise<unknown> = () => Promise.resolve();
    const Caller = (): ReactNode => {
      const { login } = useOAuth2();
      doLogin = () => login({ returnTo: "/reports" });
      return null;
    };
    render(
      <OAuth2Provider client={audienceClient()} initialState={{ user: null }}>
        <Caller />
      </OAuth2Provider>,
    );
    await act(async () => {
      await doLogin();
    });
    expect(location.assigned.length).toBe(1);
    expect(new URL(location.assigned[0]!).searchParams.get("audience")).toBe(
      "https://api.example",
    );
  });
});

describe("OAuth2Provider initialState", () => {
  it("avoids the on-mount probe when initialState is supplied", () => {
    const client = createMockOAuth2Client();
    let probeCalls = 0;
    const originalGetUser = client.getUser;
    client.getUser = () => {
      probeCalls++;
      return originalGetUser.call(client);
    };
    render(
      <OAuth2Provider
        client={client}
        initialState={{ user: { sub: "ssr-user" }, isAuthenticated: true }}
      >
        <Probe />
      </OAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("ssr-user");
    expect(probeCalls).toBe(0);
  });

  it("survives StrictMode double-mount without re-running the probe", () => {
    const client = createMockOAuth2Client();
    let probeCalls = 0;
    const originalGetUser = client.getUser;
    client.getUser = () => {
      probeCalls++;
      return originalGetUser.call(client);
    };
    render(
      <StrictMode>
        <OAuth2Provider
          client={client}
          initialState={{ user: { sub: "u4" }, isAuthenticated: true }}
        >
          <Probe />
        </OAuth2Provider>
      </StrictMode>,
    );
    expect(probeCalls).toBe(0);
  });

  it("re-syncs when a later SSR navigation supplies updated initialState (BFF login)", () => {
    // Regression: the provider must reflect a fresh initialState without a
    // remount; it previously read initialState only in the useState initializer.
    const client = createMockOAuth2Client();
    const { rerender } = render(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: false, user: null }}
      >
        <Probe />
      </OAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("false");

    rerender(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: { sub: "ssr-u" } }}
      >
        <Probe />
      </OAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("true");
    expect(screen.getByTestId("user").textContent).toBe("ssr-u");
  });

  it("re-syncs to signed-out when initialState flips to unauthenticated", () => {
    const client = createMockOAuth2Client();
    const { rerender } = render(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: true, user: { sub: "ssr-u" } }}
      >
        <Probe />
      </OAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("true");

    rerender(
      <OAuth2Provider
        client={client}
        initialState={{ isAuthenticated: false, user: null }}
      >
        <Probe />
      </OAuth2Provider>,
    );
    expect(screen.getByTestId("auth").textContent).toBe("false");
    expect(screen.getByTestId("user").textContent).toBe("none");
  });
});
