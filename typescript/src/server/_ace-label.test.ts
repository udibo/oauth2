import { describe, expect, it } from "vitest";

import { decodePunycode, hasInvalidAceLabel } from "./_ace-label.ts";

describe("decodePunycode", () => {
  it.each([
    ["bcher-kva", "bücher"],
    ["p1ai", "рф"],
    ["55qx5d", "公司"],
    ["abc-", "abc"],
  ])("decodes %s", (input, expected) => {
    expect(decodePunycode(input)).toStrictEqual(expected);
  });

  it.each(["zz", "*", "a-*", "bcher-kvä", "99999999999"])(
    "refuses %s",
    (input) => {
      expect(decodePunycode(input)).toBeNull();
    },
  );
});

describe("hasInvalidAceLabel", () => {
  it.each([
    "xn--zz.example.com",
    "a.xn--a.example.com",
    "xn--.com",
    "xn--*.example.com",
  ])("refuses %s", (host) => {
    expect(hasInvalidAceLabel(host)).toStrictEqual(true);
  });

  it.each([
    "xn--p1ai.example.com",
    "xn--abc-.example.com",
    "xn--bcher-kva.example",
    "example.com",
  ])("accepts %s", (host) => {
    expect(hasInvalidAceLabel(host)).toStrictEqual(false);
  });
});
