import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

// region check-permissions
import { checkPermissions, isUpstreamOAuth2Error } from "@udibo/oauth2/client";

async function checkPost(
  post: { id: string; organizationId: string },
  accessToken: string,
  fetch: typeof globalThis.fetch,
): Promise<string[]> {
  try {
    const { results } = await checkPermissions({
      endpoint: "https://northwind.example/api/check",
      accessToken,
      permissions: ["posts:write", "posts:delete"],
      resource: { type: "organization", id: post.organizationId },
      fetch,
    });
    return [
      `${post.id} write: ${results["posts:write"] ? "allowed" : "denied"}`,
      `${post.id} delete: ${results["posts:delete"] ? "allowed" : "denied"}`,
    ];
  } catch (error) {
    if (isUpstreamOAuth2Error(error) && error.extensions.error === "temporarily_unavailable") {
      return [`${post.id} check: temporarily unavailable`];
    }
    throw error;
  }
}
// endregion

const local = new URL("cases.json", import.meta.url);
const path = existsSync(local) ? local : new URL("../cases.json", import.meta.url);
const fixture = JSON.parse(readFileSync(path, "utf8"));
const { post, accessToken, subject, organization, permissions } = fixture;
const resource = { type: "organization", id: organization.id };

for (const { status, results, expected } of fixture.cases) {
  const requests: Request[] = [];
  const lines = await checkPost(post, accessToken, async (url, init) => {
    requests.push(new Request(url, init));
    return status === 200
      ? Response.json({ subject, resource, results })
      : new Response(null, { status });
  });

  assert.equal(requests.length, 1);
  const [request] = requests;
  assert.equal(request.method, "POST");
  assert.equal(request.url, fixture.endpoint);
  assert.equal(request.headers.get("authorization"), `Bearer ${accessToken}`);
  assert.equal(request.headers.get("content-type"), "application/json");
  assert.deepEqual(await request.json(), { permissions, resource });
  assert.deepEqual(lines, expected);
  console.log(lines.join("\n"));
}
