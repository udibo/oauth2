import { describe, expect, it } from "vitest";
import { rejection } from "../_test_assert.ts";
import { InvalidClientError, ServerError } from "../errors.ts";
import type { ClientInterface } from "../models/client.ts";
import type { ClientServiceInterface } from "./services/client.ts";
import { authenticateClientCredentials } from "./client-authentication.ts";

function clientServiceReturning(
  client: ClientInterface | undefined,
): ClientServiceInterface<ClientInterface, unknown> {
  return {
    get: () => Promise.resolve(client),
    getAuthenticated: () => Promise.resolve(client),
    getUser: () => Promise.resolve(undefined),
  } as unknown as ClientServiceInterface<ClientInterface, unknown>;
}

const client: ClientInterface = {
  id: "client-1",
  grants: ["client_credentials"],
};

describe("authenticateClientCredentials", () => {
  it("returns the client with the method its credentials used", async () => {
    expect(
      await authenticateClientCredentials(
        {
          clientId: "client-1",
          clientSecret: "secret",
          method: "client_secret_basic",
        },
        clientServiceReturning(client),
      ),
    ).toStrictEqual({ client, method: "client_secret_basic" });
  });

  it("refuses credentials no client matches", async () => {
    await rejection(
      () =>
        authenticateClientCredentials(
          { clientId: "client-1", method: "none" },
          clientServiceReturning(undefined),
        ),
      InvalidClientError,
    );
  });

  it("refuses a client whose id is not a string, since grants compare client ids with ===", async () => {
    const error = await rejection(
      () =>
        authenticateClientCredentials(
          { clientId: "1", method: "none" },
          clientServiceReturning({ ...client, id: 1 as unknown as string }),
        ),
      ServerError,
    );
    expect(error.message).toBe(
      "the client service returned a client whose id is not a string",
    );
  });
});
