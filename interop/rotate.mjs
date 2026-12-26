import { execFileSync } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
async function request(url, data, token) {
  const r = await fetch(url, {
    method: data ? "POST" : "GET",
    body: data instanceof URLSearchParams ? data : JSON.stringify(data),
    headers: {
      ...(token ? { authorization: "Bearer " + token } : {}),
      ...(data instanceof URLSearchParams ? {} : { "content-type": "application/json" }),
    },
  });
  if (!r.ok) throw Error(r.status + " " + url + " " + (await r.text()).slice(0, 120));
  return r.status === 204 ? null : r.json().catch(() => null);
}
export async function rotate(name) {
  if (name === "op") {
    execFileSync("docker", ["kill", "--signal=USR2", process.env.OP_CONTAINER]);
    await sleep(2000);
  }
  if (name === "dex") await sleep(65000);
  if (name === "hydra")
    await request("http://127.0.0.1:4445/admin/keys/hydra.openid.id-token", {
      alg: "RS256",
      use: "sig",
      kid: crypto.randomUUID(),
    });
  if (name === "kc" || name === "mapper") {
    const base = "http://127.0.0.1:9101",
      admin = base + "/admin/realms/lab";
    const { access_token: t } = await request(
      base + "/realms/master/protocol/openid-connect/token",
      new URLSearchParams({
        client_id: "admin-cli",
        grant_type: "password",
        username: "admin",
        password: "localpass",
      }),
    );
    if (name === "mapper") {
      const [client] = await request(admin + "/clients?clientId=lab", undefined, t);
      await request(
        admin + "/clients/" + client.id + "/protocol-mappers/models",
        {
          name: "lab audience",
          protocol: "openid-connect",
          protocolMapper: "oidc-audience-mapper",
          config: {
            "included.client.audience": "lab",
            "access.token.claim": "true",
            "introspection.token.claim": "true",
          },
        },
        t,
      );
    } else {
      const { id } = await request(admin, undefined, t);
      await request(
        admin + "/components",
        {
          name: crypto.randomUUID(),
          parentId: id,
          providerId: "rsa-generated",
          providerType: "org.keycloak.keys.KeyProvider",
          config: {
            priority: [String(Math.floor(Date.now() / 1000))],
            enabled: ["true"],
            active: ["true"],
            algorithm: ["RS256"],
            keySize: ["2048"],
          },
        },
        t,
      );
    }
  }
}
