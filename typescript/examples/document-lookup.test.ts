import { expect, it } from "vitest";
import { documentLookupExample, readableDocuments } from "./document-lookup.ts";

it("filters before sorting and paging and counts only the lookup requests for each page", async () => {
  expect(await documentLookupExample()).toStrictEqual([
    { user: "guest", page: 1, titles: [], lookupRequests: 1 },
    {
      user: "reader",
      page: 1,
      titles: ["Annual plan", "Design brief"],
      lookupRequests: 2,
    },
    { user: "reader", page: 2, titles: ["Meeting notes"], lookupRequests: 2 },
    {
      user: "editor",
      page: 1,
      titles: ["Annual plan", "Budget"],
      lookupRequests: 1,
    },
    {
      user: "editor",
      page: 2,
      titles: ["Design brief", "Meeting notes"],
      lookupRequests: 1,
    },
  ]);
});

it("does not serve a partial list when the next lookup fails or repeats a cursor", async () => {
  const page = { tenantWide: false, ids: ["one"], nextCursor: "next" };
  for (const status of [429, 200]) {
    let calls = 0;
    const access = readableDocuments(
      "https://tenant.example",
      "test",
      async (request) => {
        const body = await request.json();
        expect(body.cursor).toBe(calls++ === 0 ? undefined : "next");
        return Response.json(page, { status: calls === 1 ? 200 : status });
      },
    );
    await expect(access).rejects.toThrow(
      status === 429 ? "HTTP 429" : "cursor did not advance",
    );
    expect(calls).toBe(2);
  }
});
