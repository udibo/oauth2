# Run the tenant contract

Use an isolated, disposable test tenant. Give the suite only synthetic
accounts and credentials. Its setup methods add and remove memberships,
permissions, grants and sign-in methods.

1. In a .NET 10 test project with implicit usings enabled, reference
   Udibo.OAuth2.Testing and the Microsoft.AspNetCore.App shared framework.
   Include TenantContract.cs in the project.
2. In a private Node 26 test workspace, install Vitest 5 and
   @udibo/oauth2 with your package manager. Pin compatible versions in the
   lockfile and copy tenant.test.ts into the workspace.
3. Implement ITenantContractFixture or use a fresh FakeTenant. Its HTTP
   client must stay on the test issuer origin and must disable redirects.
4. Await TenantContract.RunAsync with the fixture, the absolute Node
   workspace path, the path to node_modules/vitest/vitest.mjs, the path to
   tenant.test.ts and the test cancellation token. Resolve both script
   paths from the Node workspace. Dispose the fixture after the run.

The adapter binds a temporary IPv4 loopback listener and starts a local
Vitest process. It requires the entire tenant suite to pass. It discards
child output and removes the temporary JSON report because failed
assertions can contain test credentials.
