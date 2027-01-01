import { DatabaseSync } from "node:sqlite";
import { createFakeTenant } from "@udibo/oauth2/testing";

const permission = "documents:read";
const resource = { type: "document" };
const pageSize = 2;

interface LookupPage {
  tenantWide: boolean;
  ids: string[];
  nextCursor: string | null;
}

interface DocumentPage {
  user: string;
  page: number;
  titles: string[];
  lookupRequests: number;
}

/** Load the visibility filter for one application query. A refused lookup aborts the query. */
export async function readableDocuments(
  issuer: string,
  token: string,
  send: (request: Request) => Promise<Response>,
): Promise<{ tenantWide: boolean; ids: string[] }> {
  const ids = new Set<string>();
  const cursors = new Set<string>();
  let cursor: string | undefined;
  while (true) {
    const response = await send(
      new Request(new URL("/api/check/lookup", issuer), {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ permission, resource, limit: 2, cursor }),
      }),
    );
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Lookup failed with HTTP ${response.status}`);
    }
    const page: LookupPage = await response.json();
    if (page.tenantWide === true) return { tenantWide: true, ids: [] };
    for (const id of page.ids) ids.add(id);
    if (page.nextCursor === null) return { tenantWide: false, ids: [...ids] };
    cursor = page.nextCursor;
    if (!cursor || cursors.has(cursor))
      throw new Error("Lookup cursor did not advance");
    cursors.add(cursor);
  }
}

/** Run the document list against a local fake, measuring each independent page load. */
export async function documentLookupExample(): Promise<DocumentPage[]> {
  const tenant = await createFakeTenant({ issuer: "https://tenant.example" });
  const clientId = "library";
  await tenant.addClient({
    id: clientId,
    redirectUris: ["https://library.example/callback"],
  });
  tenant.registerResourceType(resource.type);
  const users = ["guest", "reader", "editor"];
  for (const id of users) {
    await tenant.addUser({
      id,
      username: id,
      permissions: id === "editor" ? [permission] : [],
    });
  }
  tenant.addOrganization({ id: "team", slug: "team" });
  tenant.addMember("team", "reader");
  for (const id of ["brief", "notes"]) {
    tenant.grant({
      resource: { ...resource, id },
      subject: { type: "user", id: "reader" },
      permissions: [permission],
    });
  }
  for (const id of ["notes", "plan", "removed"]) {
    tenant.grant({
      resource: { ...resource, id },
      subject: { type: "organization", id: "team" },
      permissions: [permission],
    });
  }

  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`
      CREATE TABLE documents (id TEXT PRIMARY KEY, title TEXT, workspace TEXT, archived INTEGER);
      INSERT INTO documents VALUES
        ('brief', 'Design brief', 'studio', 0),
        ('notes', 'Meeting notes', 'studio', 0),
        ('plan', 'Annual plan', 'studio', 0),
        ('budget', 'Budget', 'studio', 0),
        ('draft', 'Old draft', 'studio', 1),
        ('report', 'Private report', 'finance', 0);
    `);
    const query = db.prepare(`
      SELECT title FROM documents
      WHERE workspace = ? AND archived = 0
        AND (? = 1 OR id IN (SELECT value FROM json_each(?)))
      ORDER BY title, id LIMIT ? OFFSET ?
    `);
    const pages: DocumentPage[] = [];
    for (const user of users) {
      const token = await tenant.issueAccessToken({ clientId, userId: user });
      for (let page = 1; ; page++) {
        let lookupRequests = 0;
        const access = await readableDocuments(
          tenant.issuer,
          token,
          (request) => {
            lookupRequests++;
            return tenant.fetch(request);
          },
        );
        const rows = query.all(
          "studio",
          Number(access.tenantWide),
          JSON.stringify(access.ids),
          pageSize + 1,
          (page - 1) * pageSize,
        );
        const titles = rows.slice(0, pageSize).map((row) => String(row.title));
        pages.push({ user, page, titles, lookupRequests });
        if (rows.length <= pageSize) break;
      }
    }
    return pages;
  } finally {
    db.close();
  }
}

if (import.meta.main) {
  console.table(
    (await documentLookupExample()).map(({ titles, ...cost }) => ({
      ...cost,
      documents: titles.join(", ") || "(none)",
    })),
  );
}
