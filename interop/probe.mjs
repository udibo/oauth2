import assert from "node:assert/strict";
export async function probe(name, token) {
  const send = async (v) =>
    (
      await fetch("http://127.0.0.1:9121/" + name, {
        headers: v ? { authorization: "Bearer " + v } : {},
      })
    ).status;
  assert.equal(await send(), 401);
  assert.equal(await send("invalid"), 401);
  assert.equal(await send(token), 200);
  console.error(name, "HTTP API 401/401/200 OK");
}
