import assert from "node:assert/strict";
async function status(name, token) {
  return (
    await fetch("http://127.0.0.1:9121/" + name, {
      headers: token ? { authorization: "Bearer " + token } : {},
    })
  ).status;
}
export async function probe(name, token) {
  assert.equal(await status(name), 401);
  assert.equal(await status(name, "invalid"), 401);
  assert(token);
  assert.equal(await status(name, token), 200);
  console.error(name, "HTTP API 401/401/200 OK");
}
export async function refused(name, token) {
  // Use exactly the credential that just worked, not a new empty client.
  assert(token);
  assert.equal(await status(name, token), 401);
  console.error(name, "HTTP API 401 after sign-out OK");
}
