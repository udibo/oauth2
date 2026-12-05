import { describe, expect, it } from "vitest";

import { collectParams } from "./params.ts";

describe("collectParams", () => {
  it("keeps dotted names and every repeated value in order", () => {
    expect(collectParams(new URLSearchParams("ui.tag=blue&ui.tag=green&ui.locale=en&ui.tag=red"))).toEqual({
      "ui.tag": ["blue", "green", "red"],
      "ui.locale": "en",
    });
  });

  it("reads a single occurrence as a string, including an empty one", () => {
    expect(collectParams(new URLSearchParams("state=s1&empty="))).toEqual({ state: "s1", empty: "" });
  });
});
