import http from "node:http";
import { ResourceServer, IntrospectionTokenReader } from "@udibo/oauth2/server/resource";
const endpoints = {
  udibo: "9104/introspect",
  kc: "9101/realms/lab/protocol/openid-connect/token/introspect",
  op: "9102/token/introspection",
  dex: "9103/token/introspect",
  hydra: "4445/admin/oauth2/introspect",
};
const apis = new Map();
for (const [name, url] of Object.entries(endpoints)) {
  const tokenService = new IntrospectionTokenReader({
    clientId: "lab",
    clientSecret: "lab-secret",
    introspectionEndpoint: "http://127.0.0.1:" + url,
    getClient: (d) => ({ id: d.client_id }),
    getUser: (d) => ({ id: d.sub }),
  });
  apis.set("/" + name, new ResourceServer({ services: { tokenService } }));
}
http
  .createServer(async (req, res) => {
    const api = apis.get(req.url);
    if (!api) {
      res.writeHead(404);
      return res.end();
    }
    try {
      const auth = await api.authenticate(
        new Request("http://127.0.0.1:9121" + req.url, { headers: req.headers }),
      );
      if (!auth.user?.id || auth.client.id !== "lab") {
        res.writeHead(403);
        return res.end();
      }
      res.writeHead(200);
      res.end("ok");
    } catch (e) {
      res.writeHead(api.handleAuthError(e).status);
      res.end();
    }
  })
  .listen(9121, "127.0.0.1");
