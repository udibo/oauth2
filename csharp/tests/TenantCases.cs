using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Testing.Contracts;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class TenantCases
{
    [Fact]
    public async Task ExplicitClientAndAccessCredentialUseTheInProcessHandler()
    {
        using var tenant = new FakeTenant();
        var ct = TestContext.Current.CancellationToken;
        var user = tenant.AddUser(["posts:read"]);
        var organization = tenant.AddOrganization();
        var registration = tenant.AddClient(new("https://app.example.org/cb"), confidential: false);
        Assert.Null(registration.Secret);
        Assert.Throws<ArgumentException>(() => tenant.AddClient(new("http://example.org/cb")));
        await Assert.ThrowsAsync<ArgumentException>(() => tenant.IssueAccessTokenAsync("unknown", user, cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => tenant.IssueAccessTokenAsync(registration.Id, "unknown", cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => tenant.IssueAccessTokenAsync(registration.Id, user, organization, cancellationToken: ct));
        tenant.AddMember(organization, user, ["posts:write"]);
        using var http = tenant.CreateHttpClient();
        var checker = new PermissionChecker(new() { Endpoint = new(tenant.Issuer, "api/check"), TrustedHttpClient = http });
        var token = await tenant.IssueAccessTokenAsync(registration.Id, user, cancellationToken: ct);
        var result = await checker.CheckPermissionsAsync(token, ["posts:read", "posts:write"], new CheckResource("organization", organization), ct);
        Assert.True(result.Allowed("posts:read"));
        Assert.True(result.Allowed("posts:write"));
    }

    [Fact]
    public async Task SharedTenantContractAsync()
    {
        using var tenant = new FakeTenant();
        var root = Path.GetFullPath("../../../../", AppContext.BaseDirectory);
        await TenantContract.RunAsync(tenant, root, "../typescript/node_modules/vitest/vitest.mjs", "adapters/tenant/tenant.test.ts", TestContext.Current.CancellationToken);
    }
}
