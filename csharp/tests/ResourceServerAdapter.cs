using System.Net;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ResourceServerAdapter
{
    private sealed record Client(string Id) : IClient;
    private sealed record User(string Id) : IUser;
    private sealed class Reader : ITokenReader<Client, User>
    {
        internal TokenConfirmation? Binding;
        internal DateTimeOffset? Expiry;
        public Task<Token<Client, User>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
        {
            return Task.FromResult<Token<Client, User>?>(accessToken == "credential" ? new(new(accessToken), new("app"), new("alice"))
            {
                Scope = Scope.Parse("read"),
                Confirmation = Binding,
                AccessTokenExpiresAt = Expiry,
                Claims = JsonNode.Parse("""{"roles":["editor",1],"permissions":["doc.read"],"org_id":"org","org_slug":"team","org_roles":["owner"]}""")!.AsObject()
            } : null);
        }
    }
    private static readonly Uri Target = new("https://api.example/resource?q=1");
    [Fact]
    public async Task FormRemainsReadableAndChallengeEscapingAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var reader = new Reader();
        var server = new ResourceServer<Client, User>(reader, new() { Realm = "My \"API\"", UseProblemDetails = true, ScopeSatisfies = (granted, required) => granted.ToString() == "read" && required.ToString() == "view" });
        using var request = new HttpRequestMessage(HttpMethod.Post, Target) { Content = new FormUrlEncodedContent(new Dictionary<string, string> { { "access_token", "credential" } }) };
        var context = await server.AuthenticateAsync(request, new() { Scope = Scope.Parse("view"), Roles = ["editor"], Permissions = ["doc.read"], OrganizationId = "org", OrganizationRoles = ["owner"] }, ct);
        Assert.Equal("My \"API\"", server.Realm);
        Assert.Equal(new ResourceServerOptions().ClockSkew, server.ClockSkew);
        Assert.True(server.UseProblemDetails);
        Assert.True(server.HasScope(context, Scope.Parse("view")));
        Assert.False(server.HasScope(context, Scope.Parse("write")));
        server.AssertScope(context.Scope, Scope.Parse("view"));
        var extracted = Assert.IsType<Secret>(await server.GetAccessTokenAsync(request, ct));
        Assert.True(extracted.MatchesPresented("credential"));
        var found = await server.GetTokenAsync(extracted, new(reader), ct);
        Assert.Equal(context.Client.Id, found.Client.Id);
        using var anonymous = new HttpRequestMessage(HttpMethod.Get, Target);
        Assert.Null(await server.GetAccessTokenAsync(anonymous, ct));
        await Assert.ThrowsAsync<OAuth2Exception>(() => server.GetTokenAsync(new Secret(""), new(reader), ct));
        var names = new List<string> { "doc.write" };
        var rules = new RequireConditions { Permissions = names };
        var custom = Authorization.FromValues(permissions: names, organizationId: "org", organizationRoles: ["admin"]);
        Assert.Throws<ArgumentException>(() => Authorization.FromValues(organizationSlug: "no-id"));
        names.Clear();
        Assert.True(custom.Can("doc.write"));
        Assert.True(custom.HasOrganizationRole("admin"));
        Assert.True(context.Authorization.HasScope(Scope.Parse("read")));
        Assert.True(context.Authorization.InOrganization("org"));
        Assert.True(context.Authorization.InOrganizationBySlug("team"));
        Assert.False(context.Authorization.InOrganization(null!));
        Assert.False(context.Authorization.InOrganizationBySlug(null!));
        Assert.Equal(new AuthorizationFailure.PermissionRequired("doc.write"), context.Authorization.Unmet(rules));
        Assert.Throws<OAuth2Exception>(() => server.AssertAuthorized(context, new() { OrganizationId = "team" }));
        Assert.IsType<AuthorizationFailure.Organization>(new Authorization(null).Unmet(new() { RequireOrganization = true }));
        Assert.Throws<OAuth2Exception>(() => server.AssertAuthorized(context, rules));
        Assert.Throws<OAuth2Exception>(() => server.AssertAuthorized(context, new() { OrganizationSlug = "wrong" }));
        Assert.Throws<OAuth2Exception>(() => server.AssertAuthorized(context, new() { OrganizationRoles = ["wrong"] }));
        Assert.Throws<ArgumentException>(() => new Authorization(new JsonObject(new JsonNodeOptions { PropertyNameCaseInsensitive = true })));
        Assert.Equal("alice", context.User?.Id);
        Assert.Equal("app", context.Client.Id);
        Assert.Equal("team", context.Authorization.OrganizationSlug);
        Assert.Equal("access_token=credential", await request.Content.ReadAsStringAsync(ct));
        var error = Assert.Throws<OAuth2Exception>(() => server.AssertAuthorized(context, new() { Scope = Scope.Parse("write") }));
        using var response = server.CreateErrorResponse(error, ct);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("scope=\"write\"", response.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
        Assert.Throws<OAuth2Exception>(() => server.AssertAuthorized(context, new() { Roles = ["other"] }));
        Assert.Throws<ArgumentException>(() => new ResourceServer<Client, User>(reader, new() { Realm = "x\n" }));
        Assert.False(server.ScopeSatisfies(null, Scope.Parse("view")));
        reader.Expiry = DateTimeOffset.UnixEpoch;
        await Assert.ThrowsAsync<OAuth2Exception>(() => server.AuthenticateAsync(request, cancellationToken: ct));
    }
    [Fact]
    public async Task HttpProofBindingAndReplayAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var key = DpopKey.Generate(clock);
        var reader = new Reader();
        var verifier = new DpopVerifier(new MemoryDpopReplayStore(clock), clock);
        int calls = 0;
        var server = new ResourceServer<Client, User>((message, cancellation) =>
        {
            Assert.Equal(ct, cancellation);
            Assert.Equal(Target, message.RequestUri);
            calls++;
            return Task.FromResult(new ResourceServices<Client, User>(reader, new(Target, "/")));
        }, new() { ProofVerifier = verifier, Clock = clock });
        Assert.Throws<ArgumentException>(() => new ResourceServer<Client, User>(reader, new() { ProofVerifier = verifier }));
        using var request = new HttpRequestMessage(HttpMethod.Get, Target);
        async Task<AuthenticatedContext<Client, User>> CheckAsync() => await server.AuthenticateAsync(request, cancellationToken: ct).ConfigureAwait(true);
        var denied = await Assert.ThrowsAsync<OAuth2Exception>(CheckAsync);
        using var missing = server.CreateErrorResponse(denied, ct);
        Assert.DoesNotContain("error=", missing.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
        request.Headers.Authorization = new("Bearer", "unknown");
        await Assert.ThrowsAsync<OAuth2Exception>(CheckAsync);
        request.Headers.Authorization = new("DPoP", "credential");
        await Assert.ThrowsAsync<OAuth2Exception>(CheckAsync);
        reader.Binding = new(key.Thumbprint);
        request.Headers.Authorization = new("Bearer", "credential");
        await Assert.ThrowsAsync<OAuth2Exception>(CheckAsync);
        request.Headers.Authorization = new("DPoP", "credential");
        var proof = key.CreateProof(new(HttpMethod.Get, Target) { AccessToken = new("credential") });
        request.Headers.Add("DPoP", proof.Expose());
        await CheckAsync();
        Assert.Equal(4, calls);
        var replay = await Assert.ThrowsAsync<OAuth2Exception>(CheckAsync);
        using var rejected = server.CreateErrorResponse(replay, ct);
        Assert.Equal(HttpStatusCode.Unauthorized, rejected.StatusCode);
        Assert.Contains("invalid_dpop_proof", rejected.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
    }
}
