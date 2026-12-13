import { createHash, randomBytes, randomUUID } from "node:crypto";
import { runTenantContractTests } from "../../typescript/src/testing/contract/tenant.ts";

runTenantContractTests({
  describeName: "Ruby tenant",
  setup: () => {
    const issuer = process.env.TENANT_ISSUER!;
    const redirect = process.env.TENANT_REDIRECT!;
    const client = { id: process.env.TENANT_CLIENT_ID!, secret: process.env.TENANT_CLIENT_SECRET! };
    const local = process.env.TENANT_FIXTURE_URL!;
    const seed = async (op: string, args: object) => {
      const response = await fetch(local + "/_fixture", {
        method: "POST",
        headers: { "X-Fixture-Key": process.env.TENANT_FIXTURE_KEY! },
        body: JSON.stringify({ op, ...args }),
      });
      if (!response.ok) throw new Error(await response.text());
      return await response.json();
    };
    const send: typeof fetch = (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (url.origin !== issuer) throw new Error("unexpected tenant destination");
      return fetch(local + url.pathname + url.search, request);
    };
    let cookie = "";
    let user = "";
    return {
      issuer, client, fetch: send,
      async addUser(permissions, profile = {}) {
        const id = randomUUID();
        await seed("user", { id, permissions, ...profile });
        return id;
      },
      linkAccount: (user, account) => seed("link", { user, ...account }),
      async addOrganization() {
        const id = randomUUID();
        await seed("org", { id, slug: "org-" + id });
        return id;
      },
      addMember: (org, user, permissions) => seed("member", { org, user, permissions }),
      removeMember: (org, user) => seed("remove", { org, user }),
      addRole: (permissions) => seed("role", { slug: "contract-" + randomUUID(), permissions }),
      deregisterPermission: (id) => seed("deregister", { id }),
      grant: (grant) => seed("grant", { grant }),
      async addMachineClient({ scopes, permissions, confidential = true }) {
        const id = randomUUID();
        const secret = confidential ? randomUUID() : undefined;
        await seed("machine", { id, secret, scopes, permissions });
        return { id, secret };
      },
      async signIn(id, org, options = {}) {
        if (!options.sameBrowser) {
          await seed("choose", { user: id, org });
          user = id;
          cookie = "";
        } else if (user !== id) throw new Error("wrong continued browser");
        const verifier = randomBytes(32).toString("base64url");
        const state = randomUUID();
        const q = new URLSearchParams({
          response_type: "code", client_id: client.id, redirect_uri: redirect,
          scope: "openid offline_access", state, code_challenge_method: "S256",
          code_challenge: createHash("sha256").update(verifier).digest("base64url"),
        });
        if (options.sameBrowser && org) q.set("organization", org);
        const auth = await send(issuer + "/api/oauth2/authorize?" + q, {
          redirect: "manual", headers: cookie ? { cookie } : {},
        });
        cookie = auth.headers.get("set-cookie")?.split(";")[0] ?? cookie;
        const location = new URL(auth.headers.get("location")!);
        const code = location.searchParams.get("code");
        if (!code || location.searchParams.get("state") !== state) throw new Error("authorization refused");
        const res = await send(issuer + "/api/oauth2/token", {
          method: "POST",
          headers: { authorization: "Basic " + Buffer.from(client.id + ":" + client.secret).toString("base64") },
          body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: redirect, code_verifier: verifier }),
        });
        if (!res.ok) throw new Error(await res.text());
        return await res.json();
      },
    };
  },
});
