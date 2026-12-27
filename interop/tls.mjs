import https from "node:https";
import fs from "node:fs";
const urls = {
  udibo: "9104/introspect",
  kc: "9101/realms/lab/protocol/openid-connect/token/introspect",
  op: "9102/token/introspection",
  hydra: "4445/admin/oauth2/introspect",
  dex: "9103/token/introspect",
};
https
  .createServer(
    { cert: fs.readFileSync("ports/lab.crt"), key: fs.readFileSync("tls.key") },
    async (req, res) => {
      const target = urls[req.url.slice(1)];
      if (!target || req.method !== "POST") {
        res.writeHead(404);
        return res.end();
      }
      let body = "";
      for await (const chunk of req) body += chunk;
      const r = await fetch("http://127.0.0.1:" + target, {
        method: "POST",
        headers: {
          authorization: req.headers.authorization,
          "content-type": req.headers["content-type"],
        },
        body,
      });
      res.writeHead(r.status, { "content-type": "application/json" });
      res.end(await r.text());
    },
  )
  .listen(9111, "127.0.0.1");
