import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { basicAuthorization, buildRequest, capture, check, runScenario } from "./execute.ts";
import { SUITE_ROOT, type ScenarioFile } from "./scenario.ts";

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
      if (request.url === "/cookies") {
        response
          .writeHead(200, {
            "set-cookie": ["theme=light; Path=/", "locale=en; Expires=Wed, 09 Jun 2027 10:18:14 GMT"],
            "cache-control": "no-store",
          })
          .end();
        return;
      }
      if (request.url === "/cookie") {
        response.writeHead(200, { "set-cookie": "theme=light; Path=/" }).end();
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

  it("keeps a repeated Set-Cookie as an ordered list and a single one as a string", async () => {
    const file = fileWith([
      {
        request: { path: "/cookies" },
        expect: {
          status: 200,
          headers: {
            "Set-Cookie": ["theme=light; Path=/", "locale=en; Expires=Wed, 09 Jun 2027 10:18:14 GMT"],
            "Cache-Control": "no-store",
          },
        },
      },
      { request: { path: "/cookie" }, expect: { headers: { "Set-Cookie": "theme=light; Path=/" } } },
    ]);
    await runScenario(target, file, file.scenarios[0]!);
  });

  it("fails when a repeated Set-Cookie loses a field", async () => {
    const file = fileWith([
      {
        request: { path: "/cookies" },
        expect: { headers: { "Set-Cookie": ["locale=en; Expires=Wed, 09 Jun 2027 10:18:14 GMT"] } },
      },
    ]);
    await expect(runScenario(target, file, file.scenarios[0]!)).rejects.toThrow("header Set-Cookie");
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

const basicVectors = JSON.parse(readFileSync(join(SUITE_ROOT, "vectors", "basic-auth.json"), "utf8")) as {
  encode: { client_id: string; client_secret: string; header: string }[];
};

describe("the runner's Basic header", () => {
  it.each(basicVectors.encode)("encodes $client_id:$client_secret exactly as the vector", (row) => {
    expect(basicAuthorization(row.client_id, row.client_secret)).toBe(row.header);
    const request = buildRequest("http://127.0.0.1:1", {
      path: "/token",
      basic: { username: row.client_id, password: row.client_secret },
    });
    expect(request.headers.get("authorization")).toBe(row.header);
  });
});

describe("the Location projection", () => {
  const snap = {
    status: 302,
    headers: { location: "https://rp.example/cb?ui.tag=blue&ui.tag=green&code=c1#x.y=1&x.y=2" },
    text: "",
    json: undefined,
  };

  it("keeps dotted names and repeated query and fragment values in order", () => {
    expect(capture(snap, "location.query.ui.tag", "http://t")).toEqual(["blue", "green"]);
    expect(capture(snap, "location.fragment.x.y", "http://t")).toEqual(["1", "2"]);
    expect(
      check(snap, { location: { query: { "ui.tag": ["blue", "green"], code: "c1" } } }, "http://t"),
    ).toEqual([]);
    expect(check(snap, { location: { query: { "ui.tag": "green" } } }, "http://t")).not.toEqual([]);
  });
});
