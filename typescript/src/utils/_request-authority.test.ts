import { describe, expect, it } from "vitest";

import { InvalidRequestError } from "../errors.ts";
import { thrown } from "../_test_assert.ts";
import {
  assertRequestAuthority,
  urlAuthorityMatchesHost,
} from "./_request-authority.ts";

describe("urlAuthorityMatchesHost", () => {
  it.each([
    ["http://app.example/a", "app.example"],
    ["http://app.example/a", "APP.Example"],
    ["http://app.example/a", "app.example:80"],
    ["https://app.example/a", "app.example:443"],
    ["http://app.example:8080/a", "app.example:8080"],
    ["http://[::1]:3000/a", "[::1]:3000"],
  ])("accepts %s for the Host %s", (url, host) => {
    expect(urlAuthorityMatchesHost(new URL(url), host)).toBe(true);
  });

  it.each([
    ["http://evil.example/a", "app.example"],
    ["http://app.example:8080/a", "app.example"],
    ["http://app.example/a", "app.example:8080"],
    ["https://app.example/a", "app.example:80"],
    ["http://app.example/a", "app.example:443"],
    ["http://app.example.evil.example/a", "app.example"],
    ["http://app.example/a", "evil.example@app.example"],
    ["http://app.example/a", ""],
  ])("refuses %s for the Host %j", (url, host) => {
    expect(urlAuthorityMatchesHost(new URL(url), host)).toBe(false);
  });
});

describe("assertRequestAuthority", () => {
  it("accepts a request whose URL names the host in its Host header", () => {
    assertRequestAuthority(
      new Request("http://app.example/a", { headers: { host: "app.example" } }),
    );
  });

  it("accepts a request built in process, which carries no Host header", () => {
    assertRequestAuthority(new Request("http://localhost/a"));
  });

  it("refuses a request whose URL names another host than its Host header", () => {
    const error = thrown(
      () =>
        assertRequestAuthority(
          new Request("http://evil.example/a", {
            headers: { host: "app.example" },
          }),
        ),
      InvalidRequestError,
      "request target names a different host than the Host header",
    );
    expect(error.status).toBe(400);
  });

  it.each([
    ["http://app.example./a", "app.example."],
    ["http://app.example.:8080/a", "app.example.:8080"],
    ["http://app.example./a", undefined],
  ])(
    "refuses the URL %s, whose host ends in a dot, for the Host %j",
    (url, host) => {
      const error = thrown(
        () =>
          assertRequestAuthority(
            new Request(url, host === undefined ? {} : { headers: { host } }),
          ),
        InvalidRequestError,
        "request host ends in a dot",
      );
      expect(error.status).toBe(400);
    },
  );

  it("refuses an absolute-form wire target that arrives with no Host header", () => {
    thrown(
      () =>
        assertRequestAuthority(
          new Request("http://evil.example/a"),
          "http://evil.example/a",
        ),
      InvalidRequestError,
      "request target names a host but the request has no Host header",
    );
  });

  it("accepts an origin-form wire target with no Host header, whose host the server supplied", () => {
    assertRequestAuthority(new Request("http://localhost/a"), "/a");
  });

  it("does not compare the scheme: an https URL passes for the Host it names", () => {
    assertRequestAuthority(
      new Request("https://app.example/a", {
        headers: { host: "app.example" },
      }),
      "https://app.example/a",
    );
  });
});
