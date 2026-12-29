import {once} from "node:events";
import {spawn} from "node:child_process";
import {startBridge} from "./_bridge.ts";

const bridge = await startBridge();
try {
  // Use the same scenario and stale-ledger checks as the live workers.
  // stdout belongs to the PHPUnit request bridge.
  const runner = spawn(process.execPath, [
    "../conformance/runner/src/cli.ts", "--lang", "php", "--target", bridge.url,
  ], {stdio: ["ignore", 2, 2]});
  const [status] = await once(runner, "exit");
  if (status !== 0) throw Error("Server conformance failed");
} finally {
  bridge.close();
}
