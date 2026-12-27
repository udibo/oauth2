import { probe, refused } from "./probe.mjs";
import { flow } from "./flow.mjs";
import { rotate } from "./rotate.mjs";
import { createInterface } from "node:readline";

// Keep the browser's cookies across app restarts. Only the application knows
// which client library is in use. The driver handles HTML and the HTTP probe.
export async function bridge(child, jar) {
  let accepted,
    checked = false;
  try {
    for await (const line of createInterface({ input: child.stdout })) {
      if (line.startsWith("api ") && line.split(" ").length === 3) {
        const [, name, token] = line.split(" ");
        await probe(name, token);
        accepted = { name, token };
        child.stdin.write("ok\n");
      } else if (line.startsWith("http:")) {
        const callback = await flow(line, jar);
        if (callback.pathname === "/done" && process.env.INTEROP_MODE === "switch") {
          await refused(accepted.name, accepted.token);
          accepted = undefined;
          checked = true;
        }
        child.stdin.write(callback.href + "\n");
      } else if (line.startsWith("rotate ")) {
        await rotate(line.split(" ")[1]);
        await new Promise((r) => setTimeout(r, 31000));
        child.stdin.write("ok\n");
      } else console.error(line);
    }
    if (process.env.INTEROP_MODE === "switch" && !checked) {
      throw Error("Missing denial after provider logout");
    }
  } finally {
    child.stdin.end();
  }
}
