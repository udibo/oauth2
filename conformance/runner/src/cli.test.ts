import { describe, expect, it } from "vitest";

import { parseCli } from "./cli.ts";

describe("parseCli", () => {
  it("runs the server suite for --target and the client suite for --client-target", () => {
    expect(parseCli(["--target", "http://127.0.0.1:1", "--lang", "typescript"])).toEqual({
      target: "http://127.0.0.1:1",
      mode: "server",
      lang: "typescript",
    });
    expect(parseCli(["--client-target", "http://127.0.0.1:2", "--lang", "rust", "--junit", "r.xml"])).toEqual({
      clientTarget: "http://127.0.0.1:2",
      mode: "client",
      lang: "rust",
      junit: "r.xml",
    });
  });

  it("runs the cross suite when both targets are given", () => {
    expect(parseCli(["--target", "http://a", "--client-target", "http://b", "--lang", "typescript"])).toEqual({
      target: "http://a",
      clientTarget: "http://b",
      mode: "cross",
      lang: "typescript",
    });
  });

  it("runs the BFF suite for --bff-target alone", () => {
    expect(parseCli(["--bff-target", "http://127.0.0.1:3", "--lang", "rust"])).toEqual({
      bffTarget: "http://127.0.0.1:3",
      mode: "bff",
      lang: "rust",
    });
    expect(() => parseCli(["--bff-target", "http://a", "--target", "http://b", "--lang", "rust"])).toThrow(
      "--bff-target runs alone",
    );
  });

  it("refuses no target, an invalid URL, or a missing language", () => {
    expect(() => parseCli(["--lang", "typescript"])).toThrow("is required");
    expect(() => parseCli(["--client-target", "not a url", "--lang", "typescript"])).toThrow(
      "--client-target must be a URL",
    );
    expect(() => parseCli(["--target", "http://a"])).toThrow("--lang");
  });
});
