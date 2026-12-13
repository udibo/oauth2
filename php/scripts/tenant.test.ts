// Run the reference contract unchanged. Only fixture setup crosses this pipe.
import { createConnection } from "node:net";
import { createInterface } from "node:readline";
import { runTenantContractTests } from "../../typescript/src/testing/contract/tenant.ts";
import { generateCodeChallenge, generateCodeVerifier } from "../../typescript/src/utils/pkce.ts";
import { encodeBasicAuth } from "../../typescript/src/utils/basic-auth.ts";

runTenantContractTests({
  describeName: "PHP FakeTenant",
  setup: async () => {
    const socket = createConnection(process.env.TENANT_PIPE!);
    const lines = createInterface({ input: socket })[Symbol.asyncIterator]();
    const send = async (method: string, ...args: unknown[]) => {
      socket.write(JSON.stringify([method, ...args]) + "\n");
      const row = await lines.next();
      if (row.done) throw new Error("PHP fixture closed");
      return JSON.parse(row.value);
    };
    const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = new Request(input, init);
      const [status, headers, body] = await send(
        "fetch",
        req.method,
        req.url,
        Object.fromEntries(req.headers),
        await req.text(),
      );
      return new Response(body || null, { status, headers });
    };
    const issuer = "https://tenant.example";
    const client = { id: "contract-app", secret: "contract-secret" };
    const redirectUri = "http://app.localhost/callback";
    await send("addClient", { ...client, redirectUris: [redirectUri] });
    let browserCookie: string | null = null;
    let signedIn: string | null = null;
    return {
      issuer,
      client,
      fetch,
      addUser: async (permissions, profile = {}) => {
        const user = crypto.randomUUID();
        await send("addUser", {
          id: user,
          username: user,
          permissions,
          email: profile.email,
          emailVerified: profile.emailVerified ?? true,
          hasPassword: profile.password ?? true,
        });
        return user;
      },
      linkAccount: (user, account) => send("linkAccount", user, account),
      addOrganization: async () => {
        const org = crypto.randomUUID();
        await send("addOrganization", { id: org, slug: "org-" + org });
        return org;
      },
      addMember: (org, user, permissions) =>
        send("addMember", org, user, { roles: ["member"], permissions }),
      removeMember: (org, user) => send("removeMember", org, user),
      addRole: (permissions) =>
        send("defineOrganizationRole", { slug: "contract-" + crypto.randomUUID(), permissions }),
      deregisterPermission: (key) => send("deregisterPermission", key),
      grant: async (grant) => {
        await send("registerResourceType", grant.resource.type);
        await send("grant", grant);
      },
      addMachineClient: async ({ scopes, permissions, confidential = true }) => {
        const id = "contract-machine-" + crypto.randomUUID().slice(0, 8);
        const secret = confidential ? crypto.randomUUID() : undefined;
        await send("addClient", {
          id,
          secret,
          grants: ["client_credentials"],
          scopes,
          machinePermissions: permissions,
        });
        return { id, secret };
      },
      signIn: async (userId, organizationId, options = {}) => {
        if (!options.sameBrowser) {
          await send("signInAs", userId, { organizationId });
          signedIn = userId;
          browserCookie = null;
        } else if (signedIn !== userId) {
          throw new Error("sameBrowser continues only the latest sign-in");
        }
        const verifier = generateCodeVerifier();
        const authorize = new URL("/api/oauth2/authorize", issuer);
        authorize.search = new URLSearchParams({
          response_type: "code",
          client_id: client.id,
          redirect_uri: redirectUri,
          scope: "openid offline_access",
          state: "contract",
          code_challenge: await generateCodeChallenge(verifier),
          code_challenge_method: "S256",
          ...(options.sameBrowser && organizationId ? { organization: organizationId } : {}),
        }).toString();
        const redirect = await fetch(authorize, {
          redirect: "manual",
          headers: browserCookie ? { cookie: browserCookie } : {},
        });
        await redirect.body?.cancel();
        browserCookie = redirect.headers.get("set-cookie")?.split(";")[0] ?? browserCookie;
        const code = new URL(redirect.headers.get("location")!).searchParams.get("code")!;
        const response = await fetch(new URL("/api/oauth2/token", issuer), {
          method: "POST",
          headers: {
            authorization: encodeBasicAuth(client.id, client.secret),
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code,
            redirect_uri: redirectUri,
            code_verifier: verifier,
          }),
        });
        return await response.json();
      },
      cleanup: () => {
        socket.end();
      },
    };
  },
});
