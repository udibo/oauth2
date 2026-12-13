import { runTenantContractTests } from "../../typescript/src/testing/contract/tenant.ts";

const endpoint = process.env.UDIBO_TENANT_FIXTURE!;
async function call(command: string, ...args: unknown[]) {
  const reply = await fetch(endpoint + "/" + command, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(args),
  });
  if (!reply.ok) throw new Error("Fixture command failed: " + command);
  return reply.json();
}

runTenantContractTests({
  async setup() {
    const { issuer, client } = await call("setup");
    return {
      issuer, client,
      async fetch(input, init) {
        const request = new Request(input, init);
        const { status, headers, body } = await call("send", request.url,
          request.method, Object.fromEntries(request.headers), await request.text());
        return new Response(body || null, { status, headers });
      },
      addUser: (...args) => call("user", ...args),
      addOrganization: () => call("organization"),
      addMember: (...args) => call("member", ...args),
      removeMember: (...args) => call("remove", ...args),
      addRole: (...args) => call("role", ...args),
      grant: (...args) => call("grant", ...args),
      deregisterPermission: (...args) => call("deregister", ...args),
      linkAccount: (...args) => call("link", ...args),
      signIn: (...args) => call("signin", ...args),
      addMachineClient: (...args) => call("machine", ...args),
    };
  },
});
