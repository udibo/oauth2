import { assert, describe, expect, it } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";

import { ApiKeys } from "./api-keys.tsx";
import type {
  ApiKeyCreateInput,
  ApiKeyCreateResult,
  ApiKeyItem,
} from "./api-keys.tsx";
import type { AccountActionResult } from "./types.ts";

const NOW = new Date("2026-06-01T00:00:00Z");

const KEYS: ApiKeyItem[] = [
  {
    id: "k-live",
    name: "CI deploy",
    permissions: ["reports:read", "reports:write"],
    createdAt: new Date("2026-05-01T00:00:00Z"),
    expiresAt: new Date("2026-08-01T00:00:00Z"),
    lastUsedAt: null,
    revokedAt: null,
  },
  {
    id: "k-revoked",
    name: "Old script",
    permissions: ["reports:read"],
    revokedAt: new Date("2026-05-15T00:00:00Z"),
  },
  {
    id: "k-expired",
    name: "Trial",
    permissions: ["reports:read"],
    expiresAt: new Date("2026-05-31T00:00:00Z"),
    lastUsedAt: new Date("2026-05-30T00:00:00Z"),
  },
];

const PERMISSIONS = [
  { key: "reports:read", label: "Read reports" },
  { key: "reports:write", label: "Write reports" },
];

const isoDate = (date: Date): string => date.toISOString().slice(0, 10);

function held<T>(): { promise: Promise<T>; release: (value: T) => void } {
  let release: (value: T) => void = () => {};
  const promise = new Promise<T>((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

describe("ApiKeys", () => {
  it("lists each key's name, status, dates and permissions, and offers revoke only on live keys", () => {
    const { container } = render(
      <ApiKeys
        apiKeys={KEYS}
        now={NOW}
        formatDate={isoDate}
        onRevoke={() => {}}
      />,
    );
    const items = container.querySelectorAll("li[data-oauth2-api-key]");
    expect([...items].map((item) => item.textContent)).toStrictEqual([
      "CI deployCreated 2026-05-01 · Expires 2026-08-01 · Never usedreports:read, reports:writeRevoke",
      "Old scriptRevokedreports:read",
      "TrialExpired · Last used 2026-05-30reports:read",
    ]);
    expect(
      items[1]!.getAttribute("data-oauth2-api-key-inactive"),
    ).toStrictEqual("revoked");
    expect(
      items[2]!.getAttribute("data-oauth2-api-key-inactive"),
    ).toStrictEqual("expired");
    expect(
      screen
        .getAllByRole("button")
        .map((button) => button.getAttribute("aria-label")),
    ).toStrictEqual(["Revoke CI deploy"]);
  });

  it("is read-only without callbacks, and says so when there are no keys", () => {
    const { container } = render(
      <ApiKeys apiKeys={[]} permissions={PERMISSIONS} />,
    );
    expect(screen.queryAllByRole("button")).toStrictEqual([]);
    expect(container.querySelector("form")).toBeNull();
    expect(
      container.querySelector("[data-oauth2-empty]")?.textContent,
    ).toStrictEqual("No API keys yet.");
  });

  it("revokes a key through the callback and posts its id without JavaScript", async () => {
    const revoked: string[] = [];
    const { container } = render(
      <ApiKeys
        apiKeys={KEYS}
        now={NOW}
        action="/account/api-keys"
        onRevoke={(apiKey) => {
          revoked.push(apiKey.id);
        }}
      />,
    );
    const form = container.querySelector('[data-oauth2-api-key="k-live"] form');
    assert(form instanceof HTMLFormElement);
    expect(form.getAttribute("action")).toStrictEqual("/account/api-keys");
    expect(form.getAttribute("method")).toStrictEqual("post");
    expect(Object.fromEntries(new FormData(form))).toStrictEqual({
      intent: "revoke-api-key",
      keyId: "k-live",
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Revoke CI deploy" }));
    });
    expect(revoked).toStrictEqual(["k-live"]);
  });

  it("refuses an empty create form without calling the server", async () => {
    const calls: ApiKeyCreateInput[] = [];
    render(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        onCreate={(input) => {
          calls.push(input);
        }}
      />,
    );
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    });
    expect(calls).toStrictEqual([]);
    expect(
      screen.getByLabelText("Name").getAttribute("aria-invalid"),
    ).toStrictEqual("true");
    expect(
      screen.getByRole("group", { name: "Permissions" }).textContent,
    ).toContain("Choose at least one permission.");
    const nameInput = screen.getByLabelText("Name");
    expect(document.activeElement).toStrictEqual(nameInput);
    expect(
      document.getElementById(nameInput.getAttribute("aria-describedby")!)
        ?.textContent,
    ).toStrictEqual("Enter a name for the key.");
    const readReports = screen.getByLabelText("Read reports");
    expect(readReports.getAttribute("aria-invalid")).toStrictEqual("true");
    expect(
      document.getElementById(readReports.getAttribute("aria-describedby")!)
        ?.textContent,
    ).toStrictEqual("Choose at least one permission.");
  });

  it("creates a key with the chosen fields and shows it once, focused, until dismissed", async () => {
    const calls: ApiKeyCreateInput[] = [];
    const pending = held<ApiKeyCreateResult>();
    const { container } = render(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        onCreate={(input) => {
          calls.push(input);
          return pending.promise;
        }}
      />,
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "  Nightly export  " },
    });
    fireEvent.click(screen.getByLabelText("Write reports"));
    fireEvent.change(screen.getByLabelText("Expires after"), {
      target: { value: "30" },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    });
    expect(calls).toStrictEqual([
      {
        name: "Nightly export",
        permissions: ["reports:write"],
        expiresInDays: 30,
      },
    ]);
    const submit = screen.getByRole("button", { name: "Creating…" });
    expect(submit.getAttribute("aria-disabled")).toStrictEqual("true");
    await act(async () => {
      fireEvent.click(submit);
    });
    expect(calls.length).toStrictEqual(1);

    await act(async () => {
      pending.release({ key: "udk_k_secret" });
      await pending.promise;
    });
    const panel = container.querySelector("[data-oauth2-api-key-secret]");
    assert(panel instanceof HTMLElement);
    expect(document.activeElement).toStrictEqual(panel);
    expect(
      (screen.getByLabelText("New API key") as HTMLInputElement).value,
    ).toStrictEqual("udk_k_secret");
    expect(
      (screen.getByLabelText("Name") as HTMLInputElement).value,
    ).toStrictEqual("");
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(container.querySelector("[data-oauth2-api-key-secret]")).toBeNull();
  });

  it("shows the server's errors without revealing a key", async () => {
    render(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        onCreate={(): ApiKeyCreateResult => ({
          error: "Sign in again to create a key.",
          fieldErrors: { expiresInDays: "Too long for this tenant." },
        })}
      />,
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "CI" },
    });
    fireEvent.click(screen.getByLabelText("Read reports"));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    });
    expect(screen.getByRole("alert").textContent).toStrictEqual(
      "Sign in again to create a key.",
    );
    expect(
      screen.getByLabelText("Expires after").getAttribute("aria-invalid"),
    ).toStrictEqual("true");
    expect(screen.queryByLabelText("New API key")).toBeNull();
  });

  it("posts the create form's fields natively, and shows a key a server-rendered page passes", () => {
    const { container } = render(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        action="/account/api-keys"
        createdKey="udk_k_server"
        onCreate={(): AccountActionResult => ({})}
      />,
    );
    const form = container.querySelector("form[data-oauth2-create-api-key]");
    assert(form instanceof HTMLFormElement);
    expect(form.getAttribute("action")).toStrictEqual("/account/api-keys");
    expect(form.getAttribute("method")).toStrictEqual("post");
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "CI" },
    });
    fireEvent.click(screen.getByLabelText("Read reports"));
    fireEvent.click(screen.getByLabelText("Write reports"));
    const data = new FormData(form);
    expect(data.get("intent")).toStrictEqual("create-api-key");
    expect(data.get("name")).toStrictEqual("CI");
    expect(data.getAll("permissions")).toStrictEqual([
      "reports:read",
      "reports:write",
    ]);
    expect(data.get("expiresInDays")).toStrictEqual("90");
    expect(
      (screen.getByLabelText("New API key") as HTMLInputElement).value,
    ).toStrictEqual("udk_k_server");
  });

  it("clears the chosen permissions after a create and returns focus to the screen on Done", async () => {
    const { container } = render(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        onCreate={(): ApiKeyCreateResult => ({ key: "udk_k_secret" })}
      />,
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "CI" },
    });
    fireEvent.click(screen.getByLabelText("Read reports"));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    });
    expect(
      (screen.getByLabelText("Read reports") as HTMLInputElement).checked,
    ).toStrictEqual(false);
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(document.activeElement).toStrictEqual(
      container.querySelector("[data-oauth2-api-keys]"),
    );
  });

  it("moves focus to the field a server refuses even without a summary", async () => {
    render(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        onCreate={(): ApiKeyCreateResult => ({
          fieldErrors: { expiresInDays: "Too long for this tenant." },
        })}
      />,
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "CI" },
    });
    fireEvent.click(screen.getByLabelText("Read reports"));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    });
    const select = screen.getByLabelText("Expires after");
    expect(document.activeElement).toStrictEqual(select);
    expect(
      document.getElementById(select.getAttribute("aria-describedby")!)
        ?.textContent,
    ).toStrictEqual("Too long for this tenant.");
  });

  it("shows a key passed after the first render", () => {
    const { rerender } = render(<ApiKeys apiKeys={[]} />);
    expect(screen.queryByLabelText("New API key")).toBeNull();
    rerender(<ApiKeys apiKeys={[]} createdKey="udk_k_later" />);
    expect(
      (screen.getByLabelText("New API key") as HTMLInputElement).value,
    ).toStrictEqual("udk_k_later");
  });

  it("sends the lifetime the select shows when the default is not offered", async () => {
    const calls: ApiKeyCreateInput[] = [];
    const { rerender } = render(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        lifetimeOptions={[7, 14]}
        defaultLifetimeDays={30}
        onCreate={(input) => {
          calls.push(input);
        }}
      />,
    );
    expect(
      (screen.getByLabelText("Expires after") as HTMLSelectElement).value,
    ).toStrictEqual("7");
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "CI" },
    });
    fireEvent.click(screen.getByLabelText("Read reports"));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    });
    expect(calls.map((call) => call.expiresInDays)).toStrictEqual([7]);
    rerender(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        lifetimeOptions={[60]}
        onCreate={(input) => {
          calls.push(input);
        }}
      />,
    );
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    });
    expect(calls.map((call) => call.expiresInDays)).toStrictEqual([7, 60]);
  });

  it("holds Create while a revoke is pending", async () => {
    const calls: ApiKeyCreateInput[] = [];
    const pending = held<AccountActionResult>();
    render(
      <ApiKeys
        apiKeys={KEYS}
        now={NOW}
        permissions={PERMISSIONS}
        onRevoke={() => pending.promise}
        onCreate={(input) => {
          calls.push(input);
        }}
      />,
    );
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Revoke CI deploy" }));
    });
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "CI" },
    });
    fireEvent.click(screen.getByLabelText("Read reports"));
    const submit = screen.getByRole("button", { name: "Create key" });
    expect(submit.getAttribute("aria-disabled")).toStrictEqual("true");
    await act(async () => {
      fireEvent.click(submit);
    });
    expect(calls).toStrictEqual([]);
    await act(async () => {
      pending.release({});
      await pending.promise;
    });
    expect(submit.getAttribute("aria-disabled")).toBeNull();
  });

  it("sends only the permissions still checked and selects a shown key when it is focused", async () => {
    const calls: ApiKeyCreateInput[] = [];
    render(
      <ApiKeys
        apiKeys={[]}
        permissions={PERMISSIONS}
        onCreate={(input) => {
          calls.push(input);
          return { key: "udk_k_secret" };
        }}
      />,
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "CI" },
    });
    fireEvent.click(screen.getByLabelText("Read reports"));
    fireEvent.click(screen.getByLabelText("Write reports"));
    fireEvent.click(screen.getByLabelText("Read reports"));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    });
    expect(calls.map((call) => call.permissions)).toStrictEqual([
      ["reports:write"],
    ]);
    const field = screen.getByLabelText("New API key") as HTMLInputElement;
    fireEvent.focus(field);
    expect([field.selectionStart, field.selectionEnd]).toStrictEqual([
      0,
      "udk_k_secret".length,
    ]);
  });

  it("renders every label override", () => {
    const { container } = render(
      <ApiKeys
        apiKeys={KEYS}
        now={NOW}
        formatDate={isoDate}
        permissions={[{ key: "reports:read" }]}
        createdKey="udk_k_server"
        onCreate={() => {}}
        onRevoke={() => {}}
        labels={{
          created: "Made",
          expires: "Ends",
          lastUsed: "Seen",
          neverUsed: "Unused",
          revoked: "Gone",
          expired: "Lapsed",
          revoke: "Drop",
          name: "Label",
          permissions: "Grants",
          lifetime: "Lifetime",
          lifetimeOption: (days) => `${days}d`,
          create: "Make key",
          secretNotice: "Save it.",
          secretLabel: "Your key",
          dismissSecret: "Close",
        }}
      />,
    );
    expect(
      [...container.querySelectorAll("li[data-oauth2-api-key]")].map(
        (item) => item.textContent,
      ),
    ).toStrictEqual([
      "CI deployMade 2026-05-01 · Ends 2026-08-01 · Unusedreports:read, reports:writeDrop",
      "Old scriptGonereports:read",
      "TrialLapsed · Seen 2026-05-30reports:read",
    ]);
    expect(screen.getByLabelText("Your key")).toBeTruthy();
    expect(screen.getByText("Save it.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Close" })).toBeTruthy();
    expect(screen.getByLabelText("Label")).toBeTruthy();
    expect(screen.getByRole("group", { name: "Grants" })).toBeTruthy();
    expect(screen.getByLabelText("reports:read")).toBeTruthy();
    expect(
      [...(screen.getByLabelText("Lifetime") as HTMLSelectElement).options].map(
        (option) => option.textContent,
      ),
    ).toStrictEqual(["30d", "90d", "365d"]);
    expect(screen.getByRole("button", { name: "Make key" })).toBeTruthy();
  });
});
