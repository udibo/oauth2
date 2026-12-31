# Check permissions in TypeScript

Ada wants to edit “Field notes” (`post-42`) at Northwind Press (`org-2`).
This app gates both actions on the organization that owns the post.

The lockfile pins 0.137.1 for this offline example, which uses no cookies.
For an application, use a current release with the
[cookie handling fix](https://github.com/udibo/oauth2/releases/tag/0.141.1).

Use Node.js 22.18 or later. From this directory, install the locked npm
packages once, then type-check and run offline.

```sh
npm ci --ignore-scripts
npm run typecheck
node main.ts
```

```text
post-42 write: allowed
post-42 delete: denied
post-42 check: temporarily unavailable
```

The first check returns two decisions. The second receives HTTP 503. Leave the
post unchanged until a fresh check succeeds. Other errors propagate to the caller.

`main.ts` injects a local `fetch` into the public client. It checks the outgoing
request and compares the output with `cases.json`. No account or credentials
are required. For a live check, configure the tenant's HTTPS endpoint, load the
post from trusted storage and pass the caller's access token and the real `fetch`.
