import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { buildRequest, runScenario } from "./execute.ts";
import type { ScenarioFile } from "./scenario.ts";

const calls: { method: string; url: string; body: string; auth?: string }[] = [];
let server: Server;
let target: string;

beforeAll(async () => {
  server = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk: Buffer) => (body += chunk.toString()));
    request.on("end", () => {
      calls.push({ method: request.method!, url: request.url!, body, auth: request.headers.authorization });
      if (request.url === "/authorize?state=s1") {
        response.writeHead(302, { location: "https://rp.example/cb?code=c1&state=s1" }).end();
        return;
      }
      if (request.url === "/token") {
        response
          .writeHead(200, { "content-type": "application/json", "cache-control": "no-store" })
          .end(JSON.stringify({ access_token: `at-for-${new URLSearchParams(body).get("code")}` }));
        return;
      }
      response.writeHead(request.url!.startsWith("/__conformance/") ? 204 : 404).end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
});

function fileWith(steps: unknown[]): ScenarioFile {
  return {
    path: "demo.yaml",
    area: "demo",
    seed: { clients: [] },
    scenarios: [{ id: "demo.flow", title: "flow", steps: steps as never }],
  };
}

describe("runScenario", () => {
  it("resets, follows captures between steps and checks each response", async () => {
    calls.length = 0;
    const file = fileWith([
      { login: { user: "user-alice" } },
      {
        request: { path: "/authorize", query: { state: "s1" } },
        expect: { status: 302, location: { url: "https://rp.example/cb", query: { state: "s1" } } },
        capture: { code: "location.query.code" },
      },
      { device: { user_code: "${code}", approve: "deny" } },
      {
        request: { path: "/token", form: { code: "${code}" }, basic: { username: "c id", password: "s" } },
        expect: { status: 200, headers: { "Cache-Control": "no-store" }, json: { access_token: "at-for-c1" } },
      },
    ]);
    await runScenario(target, file, file.scenarios[0]!);
    expect(calls.map(({ method, url }) => `${method} ${url}`)).toEqual([
      "POST /__conformance/reset",
      "POST /__conformance/login",
      "GET /authorize?state=s1",
      "POST /__conformance/device",
      "POST /token",
    ]);
    expect(calls[0]!.body).toBe('{"clients":[]}');
    expect(JSON.parse(calls[3]!.body)).toEqual({ user_code: "c1", approve: "deny" });
    expect(calls[4]!.auth).toBe(`Basic ${Buffer.from("c+id:s").toString("base64")}`);
  });

  it("fails with every difference and the response", async () => {
    const file = fileWith([
      { request: { path: "/token", form: { code: "x" } }, expect: { status: 400, json: { error: "invalid_grant" } } },
    ]);
    await expect(runScenario(target, file, file.scenarios[0]!)).rejects.toThrow(
      /status: expected 400, got 200\n- json.error: expected "invalid_grant", got absent/,
    );
  });

  it("fails when a capture finds nothing", async () => {
    const file = fileWith([{ request: { path: "/token", form: {} }, capture: { x: "json.refresh_token" } }]);
    await expect(runScenario(target, file, file.scenarios[0]!)).rejects.toThrow(
      "capture x from json.refresh_token found nothing",
    );
  });
});

describe("buildRequest", () => {
  it("sends repeated parameters for a list, so duplicate-parameter cases can be written", async () => {
    const request = buildRequest("http://h", { path: "/token", form: { scope: ["a", "b"] } });
    expect(request.method).toBe("POST");
    expect(await request.text()).toBe("scope=a&scope=b");
  });
});
