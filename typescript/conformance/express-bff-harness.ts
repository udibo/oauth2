/** Real Express listener for the shared BFF scenarios. @module */
import express from "express";
import { createControl } from "./bff-control.ts";
import {
  ExpressBff,
  EncryptedCookieAuthRequestStorage,
  MemoryAuthRequestStorageFactory,
} from "../src/adapters/express/bff.ts";
import {
  toFetchRequest,
  sendFetchResponse,
} from "../src/adapters/express/_common.ts";
import { listen } from "../src/adapters/express/_test_express.ts";

const app = express();
let router: express.Router | undefined;
const control = createControl(
  () => listener.origin,
  ({ options, cookie }, body) => {
    const bff = new ExpressBff({
      ...options,
      authRequestStorage: cookie
        ? new EncryptedCookieAuthRequestStorage(cookie)
        : new MemoryAuthRequestStorageFactory({ clock: options.clock }),
    });
    const routes = express.Router();
    routes.use("/auth", bff.routes());
    if (body.api_upstream !== undefined) {
      const prefix = (body.api_prefix ?? "/api").replace(/\/+$/, "");
      routes.use(prefix, bff.proxy(body.api_upstream, { stripPrefix: prefix }));
    }
    router = routes;
  },
  () => {
    router = undefined;
  },
);
app.use("/__conformance", async (req, res) => {
  await sendFetchResponse(res, await control(toFetchRequest(req, "stream")));
});
app.use((req, res, next) => {
  if (router) router(req, res, next);
  else res.status(503).json({ error: "not_seeded" });
});
const listener = await listen(app);
console.log("Listening on " + listener.origin);
process.on("SIGTERM", () => {
  void listener.close();
});
