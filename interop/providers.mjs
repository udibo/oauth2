// One registration, redirect URI, and set of requested scopes on both legs.
const providers = {
  udibo: "9104",
  kc: "9101/realms/lab",
  op: "9102",
  dex: "9103",
  hydra: "4444/",
};
export function config(name) {
  if (!Object.hasOwn(providers, name)) throw Error("unknown provider");
  return {
    issuer: "http://127.0.0.1:" + providers[name],
    scope: "openid profile email" + (["op", "dex", "hydra"].includes(name) ? " offline_access" : ""),
  };
}
