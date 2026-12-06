import { describe, expect, it } from "vitest";
import { thrown } from "../_test_assert.ts";
import { isOAuth2Error } from "../errors.ts";
import {
  Scope,
  ScopeSyntaxError,
  NQCHAR,
  SCOPE,
  SCOPE_TOKEN,
} from "./scope.ts";

describe("NQCHAR", () => {
  it("should match valid NQCHAR characters", () => {
    expect(NQCHAR.test("!")).toBe(true);
    expect(NQCHAR.test("#")).toBe(true);
    expect(NQCHAR.test("A")).toBe(true);
    expect(NQCHAR.test("z")).toBe(true);
    expect(NQCHAR.test("~")).toBe(true);
  });

  it("should not match invalid characters", () => {
    expect(NQCHAR.test('"')).toBe(false);
    expect(NQCHAR.test("\\")).toBe(false);
    expect(NQCHAR.test(" ")).toBe(false);
  });
});

describe("SCOPE", () => {
  it("should match empty string", () => {
    expect(SCOPE.test("")).toBe(true);
  });

  it("should match single token", () => {
    expect(SCOPE.test("a")).toBe(true);
    expect(SCOPE.test("read")).toBe(true);
  });

  it("should match multiple space-separated tokens", () => {
    expect(SCOPE.test("a b a c")).toBe(true);
    expect(SCOPE.test("read write")).toBe(true);
    expect(SCOPE.test("!#0A[]a~ !#1B[]b~ !#0A[]a~ !#2C[]c~")).toBe(true);
  });

  it("should not match leading/trailing spaces", () => {
    expect(SCOPE.test(" ")).toBe(false);
    expect(SCOPE.test(" a")).toBe(false);
    expect(SCOPE.test("a ")).toBe(false);
  });

  it("should not match multiple spaces between tokens", () => {
    expect(SCOPE.test("a  b")).toBe(false);
  });

  it("should not match invalid characters", () => {
    expect(SCOPE.test('"')).toBe(false);
    expect(SCOPE.test('a"b')).toBe(false);
    expect(SCOPE.test('a b"c a d')).toBe(false);
    expect(SCOPE.test("\\")).toBe(false);
    expect(SCOPE.test("a\\b")).toBe(false);
    expect(SCOPE.test("a b\\c a d")).toBe(false);
  });
});

describe("SCOPE_TOKEN", () => {
  it("should return null for empty string", () => {
    expect("".match(SCOPE_TOKEN)).toStrictEqual(null);
  });

  it("should extract single token", () => {
    expect("a".match(SCOPE_TOKEN)).toStrictEqual(["a"]);
  });

  it("should extract multiple tokens", () => {
    expect("a b a c".match(SCOPE_TOKEN)).toStrictEqual(["a", "b", "a", "c"]);
  });

  it("should extract complex tokens", () => {
    expect(
      "!#0A[]a~ !#1B[]b~ !#0A[]a~ !#2C[]c~".match(SCOPE_TOKEN),
    ).toStrictEqual(["!#0A[]a~", "!#1B[]b~", "!#0A[]a~", "!#2C[]c~"]);
  });
});

describe("Scope", () => {
  describe("constructor", () => {
    it("should accept valid scope strings", () => {
      new Scope("a");
      new Scope("a b a c");
      new Scope("!#0A[]a~ !#1B[]b~ !#0A[]a~ !#2C[]c~");
    });

    it("should accept empty string", () => {
      const scope = new Scope("");
      expect(scope.toString()).toBe("");
    });

    it("should throw ScopeSyntaxError, a plain error, for invalid scope", () => {
      thrown(() => new Scope(" "), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope(" a"), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope("a "), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope("a  b"), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope('"'), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope('a"b'), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope('a b"ca d'), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope("\\"), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope("a\\b"), ScopeSyntaxError, "invalid scope");
      thrown(() => new Scope("a b\\c a d"), ScopeSyntaxError, "invalid scope");
    });
  });

  describe("parse errors", () => {
    it("are not OAuth errors", () => {
      try {
        new Scope("a  b");
      } catch (error) {
        expect(isOAuth2Error(error)).toBe(false);
      }
    });
  });

  describe("toString", () => {
    it("should return deduplicated space-separated tokens", () => {
      let scope = new Scope("a");
      expect(scope.toString()).toBe("a");

      scope = new Scope("a b a c");
      expect(scope.toString()).toBe("a b c");

      scope = new Scope("!#0A[]a~ !#1B[]b~ !#0A[]a~ !#2C[]c~");
      expect(scope.toString()).toBe("!#0A[]a~ !#1B[]b~ !#2C[]c~");
    });

    it("should be idempotent", () => {
      const scope = new Scope("a b c");
      expect(scope.toString()).toBe("a b c");
      expect(scope.toString()).toBe("a b c");
    });
  });

  describe("toJSON", () => {
    it("should return same as toString", () => {
      let scope = new Scope("a");
      expect(scope.toJSON()).toBe("a");

      scope = new Scope("a b a c");
      expect(scope.toJSON()).toBe("a b c");

      scope = new Scope("!#0A[]a~ !#1B[]b~ !#0A[]a~ !#2C[]c~");
      expect(scope.toJSON()).toBe("!#0A[]a~ !#1B[]b~ !#2C[]c~");
    });
  });

  describe("immutability", () => {
    it("has no mutating methods and set operations return new scopes", () => {
      const scope = new Scope("a b c");
      for (const name of ["add", "remove", "clear"]) {
        expect(name in scope).toBe(false);
      }
      const other = new Scope("b d");
      expect(scope.union(other).toString()).toBe("a b c d");
      expect(scope.intersection(other).toString()).toBe("b");
      expect(scope.difference(other).toString()).toBe("a c");
      expect(scope.toString()).toBe("a b c");
      expect(other.toString()).toBe("b d");
    });
  });

  describe("has and isSupersetOf", () => {
    it("has compares one token exactly", () => {
      const scope = new Scope("a b c");
      expect(scope.has("a")).toBe(true);
      expect(scope.has("A")).toBe(false);
      expect(scope.has("a b")).toBe(false);
    });

    it("isSupersetOf is set containment, true for the empty scope", () => {
      const scope = new Scope("a b c");
      expect(scope.isSupersetOf(new Scope("a b"))).toBe(true);
      expect(scope.isSupersetOf(new Scope("c a"))).toBe(true);
      expect(scope.isSupersetOf(new Scope("c d"))).toBe(false);
      expect(scope.isSupersetOf(new Scope())).toBe(true);
    });
  });

  describe("equals", () => {
    it("ignores order but not size", () => {
      const scope = new Scope("a b c");
      expect(scope.equals(new Scope("b c a"))).toBe(true);
      expect(scope.equals(new Scope("a b"))).toBe(false);
      expect(scope.equals(new Scope("a b c d"))).toBe(false);
      expect(scope.equals(new Scope("a d c"))).toBe(false);
    });
  });

  describe("set operations", () => {
    it("union and intersection keep the first scope's order", () => {
      expect(new Scope("b a").union(new Scope("c a")).toString()).toBe("b a c");
      expect(new Scope("c b a").intersection(new Scope("a c")).toString()).toBe(
        "c a",
      );
    });
  });

  describe("fromTokens", () => {
    it("checks each token, drops duplicates and keeps first-seen order", () => {
      expect(Scope.fromTokens(["b", "a", "b"]).toString()).toBe("b a");
      expect(Scope.fromTokens([]).isEmpty).toBe(true);
      for (const invalid of ["", "a b", 'a"b']) {
        expect(() => Scope.fromTokens([invalid])).toThrow(ScopeSyntaxError);
      }
    });
  });

  describe("untyped callers", () => {
    it("refuses a string where a scope is expected", () => {
      const scope = new Scope("read admin");
      const text = "admin" as never;
      for (const call of [
        () => scope.isSupersetOf(text),
        () => scope.equals(text),
        () => scope.union(text),
        () => scope.intersection(text),
        () => scope.difference(text),
      ]) {
        expect(call).toThrow(TypeError);
      }
      expect(scope.toString()).toBe("read admin");
    });
  });

  describe("JSON", () => {
    it("serializes as the space-delimited string", () => {
      expect(JSON.stringify({ scope: new Scope("read write") })).toBe(
        '{"scope":"read write"}',
      );
    });
  });

  describe("size", () => {
    it("should return the number of unique tokens", () => {
      expect(new Scope().size).toBe(0);
      expect(new Scope("a").size).toBe(1);
      expect(new Scope("a b c").size).toBe(3);
      expect(new Scope("a b a c").size).toBe(3);
    });
  });

  describe("iterator", () => {
    it("should iterate over tokens", () => {
      const scope = new Scope("a c b d");
      expect([...scope].sort()).toStrictEqual(["a", "b", "c", "d"]);
    });
  });
});

describe("Scope.has", () => {
  it("throws a TypeError for a value that is not a string", () => {
    const scope = new Scope("read");
    expect(() => scope.has(new Scope("read") as unknown as string)).toThrow(
      TypeError,
    );
  });

  it("never holds a string of several tokens", () => {
    expect(new Scope("read write").has("read write")).toBe(false);
  });
});
