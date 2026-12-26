import Provider from "oidc-provider";
import { generateKeyPair, exportJWK } from "jose";
import http from "node:http";
const keys = [];
let dispatch;
async function rotate() {
  const { privateKey } = await generateKeyPair("RS256", { extractable: true });
  keys.unshift({
    ...(await exportJWK(privateKey)),
    kid: crypto.randomUUID(),
    use: "sig",
    alg: "RS256",
  });
  const p = new Provider("http://127.0.0.1:9102", {
    jwks: { keys: [...keys] },
    cookies: { keys: ["local-test-key"] },
    clients: [
      {
        client_id: "lab",
        client_secret: "lab-secret",
        redirect_uris: ["http://127.0.0.1:9100/cb"],
        post_logout_redirect_uris: ["http://127.0.0.1:9100/done"],
        grant_types: ["authorization_code", "refresh_token"],
        token_endpoint_auth_method: "client_secret_basic",
      },
    ],
    features: { introspection: { enabled: true }, revocation: { enabled: true } },
    rotateRefreshToken: true,
  });
  dispatch = p.callback();
}
await rotate();
process.on("SIGUSR2", rotate);
http.createServer((req, res) => dispatch(req, res)).listen(9102, "127.0.0.1");
