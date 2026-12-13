using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Testing.Contracts;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class TenantCases
{
    [Fact]
    public async Task SharedTenantContractAsync()
    {
        using var tenant = new FakeTenant();
        var root = Path.GetFullPath("../../../../", AppContext.BaseDirectory);
        await TenantContract.RunAsync(tenant, root, "../typescript/node_modules/vitest/vitest.mjs", "adapters/tenant/tenant.test.ts", TestContext.Current.CancellationToken);
    }
}
