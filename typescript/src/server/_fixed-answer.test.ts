import { describe, expect, it } from "vitest";

import {
  AccessDeniedError,
  ServerError,
  TemporarilyUnavailableError,
} from "../errors.ts";
import { fixedAnswer } from "./_fixed-answer.ts";

describe("fixedAnswer", () => {
  it("resolves the value when the code succeeds", async () => {
    await expect(fixedAnswer(() => Promise.resolve(7))).resolves.toEqual({
      value: 7,
    });
  });

  it("resolves undefined for a local OAuth error below 500", async () => {
    await expect(
      fixedAnswer(() => Promise.reject(new AccessDeniedError("no"))),
    ).resolves.toBe(undefined);
  });

  it("rethrows a server_error unchanged", async () => {
    const error = new ServerError("down");
    await expect(fixedAnswer(() => Promise.reject(error))).rejects.toBe(error);
  });

  it("answers any other OAuth error of 500 or more as server_error", async () => {
    const error = new TemporarilyUnavailableError("busy");
    const failure = await fixedAnswer(() => Promise.reject(error)).catch(
      (thrown: unknown) => thrown,
    );
    expect(failure).toBeInstanceOf(ServerError);
    expect((failure as Error).cause).toBe(error);
  });

  it("answers a plain error as server_error", async () => {
    const error = new Error("database down");
    const failure = await fixedAnswer(() => Promise.reject(error)).catch(
      (thrown: unknown) => thrown,
    );
    expect(failure).toBeInstanceOf(ServerError);
    expect((failure as Error).cause).toBe(error);
  });

  it("propagates an abort", async () => {
    const abort = new DOMException("aborted", "AbortError");
    await expect(fixedAnswer(() => Promise.reject(abort))).rejects.toBe(abort);
  });
});
