import { probe } from "./probe.mjs";
import { flow } from "./flow.mjs";
import { rotate } from "./rotate.mjs";
import { CookieJar } from "tough-cookie";
import { createInterface } from "node:readline";
const jar = new CookieJar();
for await (const line of createInterface({ input: process.stdin })) {
  try {
    if (line.startsWith("api ") && line.split(" ").length === 3) {
      const [, name, token] = line.split(" ");
      await probe(name, token);
      console.log("ok");
      continue;
    }
    if (line.startsWith("http:")) {
      if (line.includes("response_type=code") && !line.includes("code_challenge_method=S256"))
        throw Error("no PKCE");
      console.log((await flow(line, jar)).href);
    } else if (line.startsWith("rotate ")) {
      await rotate(line.split(" ")[1]);
      await new Promise((r) => setTimeout(r, 31000));
      console.log("ok");
    } else console.error(line);
  } catch (e) {
    console.error(e.message);
    process.exitCode = 1;
    console.log("failed");
  }
}
