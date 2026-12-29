import { describe, expect, it } from "vitest";
import { HttpError } from "@udibo/http-error";
import {
  InsufficientScopeError,
  InvalidRequestError,
  isOAuth2Error,
  OAuth2Error,
  ServerError,
  TemporarilyUnavailableError,
  toOAuth2Error,
} from "./errors.ts";

describe("OAuth2Error", () => {
  describe("constructor", () => {
    it("should create error with default values", () => {
      const error = new OAuth2Error(undefined, { status: 500 });
      expect(error.status).toBe(500);
      expect(error.extensions.error).toBe("server_error");
      expect(error.extensions.error_uri).toBe(undefined);
    });

    it("should create error with message", () => {
      const error = new OAuth2Error("test message", { status: 400 });
      expect(error.status).toBe(400);
      expect(error.message).toBe("test message");
    });

    it("should create error with options", () => {
      const error = new OAuth2Error("test", {
        status: 400,
        extensions: {
          error: "custom_error",
          error_uri: "https://example.com/error",
        },
      });
      expect(error.extensions.error).toBe("custom_error");
      expect(error.extensions.error_uri).toBe("https://example.com/error");
    });
  });

  describe("a server error's message", () => {
    const SECRET = "pool exhausted";

    it.each([
      ["ServerError", new ServerError(SECRET, { expose: true })],
      [
        "TemporarilyUnavailableError",
        new TemporarilyUnavailableError(SECRET, { expose: true }),
      ],
      [
        "a client error answered with a 5xx status",
        new InvalidRequestError(SECRET, { expose: true, status: 502 }),
      ],
      [
        "a plain HttpError with an OAuth2 code",
        new HttpError({
          status: 500,
          message: SECRET,
          expose: true,
          extensions: { error: "server_error" },
        }),
      ],
    ])("is never sent for %s, even with expose: true", (_name, error) => {
      const answered = toOAuth2Error(error);
      expect(answered.message).toBe(SECRET);
      expect(answered.expose).toBe(false);
      expect(JSON.stringify(answered.toJSON())).not.toContain(SECRET);
      expect(answered.detail).toBe(
        new HttpError({ status: answered.status }).detail,
      );
    });

    it("is not sent when the error renders itself", async () => {
      const error = new ServerError(SECRET, { expose: true });
      expect(error.expose).toBe(false);
      expect(await error.getResponse().text()).not.toContain(SECRET);
    });

    it("gives way to a detail written for the client", () => {
      const error = new ServerError(SECRET, { detail: "Try again later." });
      expect(toOAuth2Error(error).detail).toBe("Try again later.");
    });
  });

  describe("toJSON", () => {
    it("should include error_uri extension when set", () => {
      const error = new OAuth2Error("Error", {
        status: 400,
        extensions: {
          error: "test_error",
          error_description: "Error",
          error_uri: "https://example.com",
        },
      });
      const json = error.toJSON();
      expect(json.error).toBe("test_error");
      expect(json.error_description).toBe("Error");
      expect(json.error_uri).toBe("https://example.com");
    });
  });
});

describe("isOAuth2Error", () => {
  it("should return true for OAuth2Error instances", () => {
    expect(isOAuth2Error(new OAuth2Error(undefined, { status: 400 }))).toBe(
      true,
    );
    expect(isOAuth2Error(new InvalidRequestError())).toBe(true);
    expect(isOAuth2Error(new ServerError())).toBe(true);
  });

  it("should return false for non-OAuth2Error values", () => {
    expect(isOAuth2Error(new Error())).toBe(false);
    expect(isOAuth2Error(null)).toBe(false);
    expect(isOAuth2Error(undefined)).toBe(false);
    expect(isOAuth2Error("error")).toBe(false);
    expect(isOAuth2Error({})).toBe(false);
  });
});

describe("InvalidRequestError", () => {
  it("should have correct defaults", () => {
    const error = new InvalidRequestError();
    expect(error.status).toBe(400);
    expect(error.extensions.error).toBe("invalid_request");
    expect(isOAuth2Error(error)).toBe(true);
  });

  it("should accept message", () => {
    const error = new InvalidRequestError("missing parameter");
    expect(error.message).toBe("missing parameter");
  });

  it("replaces the class title with a title option", () => {
    const error = new InvalidRequestError("m", { title: "Bad Filter" });
    expect(error.title).toBe("Bad Filter");
    expect(error.toJSON().title).toBe("Bad Filter");
    expect(new InvalidRequestError("m").title).toBe("Invalid Request");
  });

  it("should accept cause", () => {
    const cause = new Error("original error");
    const error = new InvalidRequestError("failed", { cause });
    expect(error.cause).toBe(cause);
  });
});

describe("InsufficientScopeError", () => {
  it("should store required scope", () => {
    const error = new InsufficientScopeError("need admin scope", {
      extensions: { requiredScope: "admin" },
    });
    expect(error.extensions.requiredScope).toBe("admin");
  });
});
