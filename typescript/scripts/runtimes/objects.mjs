// Test entry point only. Never deploy. The runner supplies a per-run secret.
import { SessionObject as Base } from "./sessions.mjs";
export class SessionObject extends Base {
  async fetch(request) {
    const op = request.headers.get("test");
    if (op === "alarm") return Response.json(await this.storage.getAlarm());
    if (op === "exists")
      return Response.json(!!(await this.storage.get("record")));
    if (op === "expire") {
      const row = await this.storage.get("record");
      await this.storage.put("record", { ...row, until: Date.now() - 1 });
      return Response.json(true);
    }
    return super.fetch(request);
  }
}
export default {
  fetch(request, env) {
    if (!env.TEST_KEY || request.headers.get("authorization") !== env.TEST_KEY)
      return new Response(null, { status: 403 });
    return env.SESSIONS.getByName(request.headers.get("name")).fetch(request);
  },
};
