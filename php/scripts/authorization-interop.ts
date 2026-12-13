// Generate the reference side of the PHP claim and condition conversion check.
import {authorizationFromClaims} from "../../typescript/src/models/authorization.ts";
import {Scope} from "../../typescript/src/models/scope.ts";
import {ResourceServer} from "../../typescript/src/server/resource-server.ts";

const server = new ResourceServer({resolve: () => { throw Error("No HTTP in this check"); }});
const organizations = [
  undefined, {kind: "any"},
  ...["0", "docs"].flatMap(value => [
    {kind: "is", organization: {kind: "id", id: value}},
    {kind: "is", organization: {kind: "slug", slug: value}},
  ]),
];
const states = [
  null,
  {org_slug:"docs", org_roles:["owner"], roles: "staff", permissions: {0:"write"}},
  {org_id:"0", org_slug:"docs", roles:[1, "staff", "staff"], org_roles:["owner"], permissions:["write"]},
  {org_id:"docs", roles:["staff"], org_roles:["member"], permissions:["0"]},
];
for (const claims of states) {
  for (const granted of [null, "read write"]) {
    const scope = granted === null ? null : new Scope(granted);
    const authorization = authorizationFromClaims(claims, scope);
    for (const organization of organizations) {
      for (const other of [{}, {role:["staff"]}, {orgRole:["owner"]}, {permission:["write"]}, {role:["staff"],orgRole:["owner"],permission:["write"]}]) {
        for (const required of [null, "read", "admin"]) {
          const conditions = {organization, ...other, scope:required === null ? undefined : new Scope(required)};
          let refusal = null;
          try {
            server.assertAuthorized({authorization,scope}, conditions);
          } catch (error) {
            if (error.extensions.error !== "insufficient_scope" && error.extensions.error !== "insufficient_permissions") throw error;
            refusal = [error.extensions.error, error.detail];
          }
          console.log(JSON.stringify({claims,granted,organization,...other,required,refusal,read:authorization.hasScope("read")}));
        }
      }
    }
  }
}
