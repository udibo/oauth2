using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Testing.Contracts;
using Xunit;

namespace Udibo.OAuth2.Tests;

// The tenant bridge serves a child Vitest process on Kestrel. Give its callbacks
// the thread pool while the shared suite runs with its normal time limits.
[CollectionDefinition("Tenant bridge", DisableParallelization = true)]
[System.Diagnostics.CodeAnalysis.SuppressMessage("Maintainability", "CA1515", Justification = "xUnit1027 requires a public collection definition.")]
public sealed class TenantBridge;

[Collection("Tenant bridge")]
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
    public async Task JwtRegistrationUsesThePublishedSigningKey()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var tenant = new FakeTenant(clock: clock);
        var user = tenant.AddUser(["posts:read"], username: "alice");
        var org = tenant.AddOrganization();
        tenant.AddMember(org, user, ["posts:write"]);
        var options = new FakeTenantClientOptions
        {
            Id = "rp",
            Secret = new("test-secret"),
            RedirectUris = [new("https://one.example/cb"), new("https://two.example/cb")],
            Audience = "blog",
            AccessTokenFormat = AccessTokenFormat.Jwt
        };
        var app = tenant.RegisterClient(options);
        Assert.Throws<ArgumentException>(() => tenant.RegisterClient(options));
        Assert.Throws<ArgumentException>(() => tenant.RegisterClient(new() { Id = "machine", Grants = [GrantType.ClientCredentials] }));
        var token = await tenant.IssueAccessTokenAsync(app.Id, user, org, cancellationToken: ct);
        using var http = tenant.CreateHttpClient();
        var keys = System.Text.Json.JsonElement.Parse(await http.GetStringAsync(new Uri(tenant.Issuer, "/api/oauth2/jwks"), ct));
        using var key = JwsKey.ImportPublic(keys.GetProperty("keys")[0]);
        var claims = key.VerifyAccessToken(token, tenant.Issuer.OriginalString, "blog", clock);
        Assert.True(claims.HasValue);
        Assert.Equal("alice", claims.Value.GetProperty("username").GetString());
        Assert.Equal(org, claims.Value.GetProperty("org_id").GetString());
    }

    [Fact]
    public async Task BrowserSessionKeepsThirdPartyCredentialsIndependent()
    {
        var ct = TestContext.Current.CancellationToken;
        using var tenant = new FakeTenant();
        using var http = tenant.CreateHttpClient();
        var user = tenant.AddUser(["read"]);
        var org = tenant.AddOrganization(slug: "team");
        tenant.AddMember(org, user, ["edit"]);
        var callback = new Uri("https://rp.example/cb");
        var own = tenant.AddClient(callback);
        var third = tenant.RegisterClient(new() { Id = "third", RedirectUris = [callback], ThirdParty = true });
        DirectClient Create(FakeTenantClient app) => new(new()
        {
            Issuer = tenant.Issuer,
            ClientId = app.Id,
            ClientSecret = app.Secret,
            TrustedHttpClient = http,
            RedirectUri = callback,
            Scope = Scope.Parse("openid")
        });
        var client = Create(own);
        var other = Create(third);
        var login = await client.LoginAsync(cancellationToken: ct);
        using var anonymous = await http.GetAsync(login.Url, ct);
        Assert.False(anonymous.Headers.Contains("Set-Cookie"));
        tenant.SignInAs(user, userAgent: "Test");
        var refused = await client.LoginAsync(new() { ExtraParameters = new Dictionary<string, string> { ["organization"] = "missing" } }, ct);
        using var denied = await http.GetAsync(refused.Url, ct);
        Assert.Contains("error=invalid_request", denied.Headers.Location!.Query, StringComparison.Ordinal);
        Assert.Contains("state=" + refused.State, denied.Headers.Location.Query, StringComparison.Ordinal);
        string? cookie = null;
        async Task<Secret> Login(DirectClient rp)
        {
            var redirect = await rp.LoginAsync(new() { ExtraParameters = new Dictionary<string, string> { ["organization"] = "team" } }, ct).ConfigureAwait(false);
            using var browser = new HttpRequestMessage(HttpMethod.Get, redirect.Url);
            if (cookie != null) browser.Headers.Add("Cookie", cookie);
            using var response = await http.SendAsync(browser, ct).ConfigureAwait(false);
            cookie ??= response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
            var signedIn = await rp.HandleAuthorizationCallbackAsync(response.Headers.Location!, ct).ConfigureAwait(false);
            return signedIn.Tokens.AccessToken;
        }
        var first = await Login(client).ConfigureAwait(true);
        await Login(other).ConfigureAwait(true);
        var second = await Login(client).ConfigureAwait(true);
        Assert.False((await client.IntrospectAsync(first, cancellationToken: ct)).GetProperty("active").GetBoolean());
        Assert.True((await client.IntrospectAsync(second, cancellationToken: ct)).GetProperty("active").GetBoolean());
        await client.RevokeAsync(second, cancellationToken: ct);
        await other.RefreshAsync(cancellationToken: ct);
        var claims = await other.GetUserInfoAsync(ct);
        Assert.Equal(user, claims.GetProperty("sub").GetString());
        tenant.SignInAs(null);
    }

    [Theory]
    [InlineData("AssertionError", "assertion")]
    [InlineData("Test timed out", "timeout")]
    [InlineData("fetch failed", "transport")]
    [InlineData("Fixture command failed", "fixture")]
    [InlineData("unexpected", "other")]
    public void TenantDiagnosticsOnlyReportPositionsCountsAndCategories(string message, string category)
    {
        const string report = """
            {"testResults":[{"assertionResults":[
              {"ancestorTitles":["Udibo Identity tenant contract"],"fullName":"first","status":"passed"},
              {"ancestorTitles":["Udibo Identity tenant contract"],"fullName":"sensitive","status":"failed","failureMessages":["AssertionError: sensitive"]}
            ]}]}
            """;
        var failure = Assert.Throws<InvalidDataException>(() => TenantContract.CheckReport(1, report.Replace("AssertionError", message, StringComparison.Ordinal)));
        Assert.Contains("[2]", failure.Message, StringComparison.Ordinal);
        Assert.Contains(category, failure.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("sensitive", failure.ToString(), StringComparison.Ordinal);
        var malformed = Assert.Throws<InvalidDataException>(() => TenantContract.CheckReport(1, "sensitive"));
        Assert.DoesNotContain("sensitive", malformed.ToString(), StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => TenantContract.CheckReport(0, "{}"));
    }

    [Fact]
    public async Task SharedTenantContractAsync()
    {
        using var tenant = new FakeTenant();
        var root = Path.GetFullPath("../../../../", AppContext.BaseDirectory);
        await TenantContract.RunAsync(tenant, root, "../typescript/node_modules/vitest/vitest.mjs", "adapters/tenant/tenant.test.ts", TestContext.Current.CancellationToken);
    }
}
