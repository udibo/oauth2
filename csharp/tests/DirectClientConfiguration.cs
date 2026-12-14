using System.Text;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class DirectClientConfiguration
{
    private static readonly Uri Issuer = new("https://issuer.example");

    internal sealed class LoginBytes : System.Security.Cryptography.RandomNumberGenerator
    {
        internal List<byte[]> Buffers { get; } = [];
        public override void GetBytes(byte[] data)
        {
            Buffers.Add(data);
            Array.Fill(data, (byte)Buffers.Count);
        }
    }

    [Fact]
    public async Task LoginDrawsIndependentStateAndVerifierAndClearsBuffers()
    {
        using var source = new LoginBytes();
        var client = new DirectClient(new()
        {
            Issuer = Issuer,
            ClientId = "app",
            LoginRandom = source,
            RedirectUri = new("https://app.example/cb"),
            Endpoints = new() { Authorization = new(Issuer, "authorize"), Jwks = new(Issuer, "keys") }
        });
        var login = await client.LoginAsync(cancellationToken: TestContext.Current.CancellationToken);
        static string Encoded(byte value) => System.Buffers.Text.Base64Url.EncodeToString(Enumerable.Repeat(value, 32).ToArray());
        Assert.Equal(Encoded(1), login.State);
        Assert.Contains("code_challenge=" + Pkce.Challenge(new Secret(Encoded(2))), login.Url.Query, StringComparison.Ordinal);
        Assert.Equal(2, source.Buffers.Count);
        Assert.All(source.Buffers, buffer => Assert.Equal(new byte[32], buffer));
    }

    private sealed class PausedRefresh : IRefreshTokenStorage
    {
        internal TaskCompletionSource<Secret?> Read { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<Secret?> GetAsync(CancellationToken cancellationToken = default) => Read.Task.WaitAsync(cancellationToken);
        public Task ClearAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task SetAsync(Secret value, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    [Fact]
    public async Task CallbackCannotConsumePendingStateDuringLogout()
    {
        var ct = TestContext.Current.CancellationToken;
        var storage = new PausedRefresh();
        var client = new DirectClient(new()
        {
            Issuer = Issuer,
            ClientId = "app",
            RefreshTokenStorage = storage,
            RedirectUri = new("https://app.example/cb"),
            Endpoints = new() { Authorization = new(Issuer, "authorize"), Jwks = new(Issuer, "keys") }
        });
        var login = await client.LoginAsync(cancellationToken: ct);
        var logout = client.LogoutAsync(cancellationToken: ct);
        var callback = client.HandleAuthorizationCallbackAsync(new("https://app.example/cb?code=code&state=" + login.State), ct);
        Assert.False(callback.IsCompleted);
        storage.Read.SetResult(null);
        Assert.Null(await logout.ConfigureAwait(true));
        var error = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => callback);
        Assert.Equal(ErrorCode.InvalidGrant, error.Code);
    }

    [Fact]
    public void RejectIncompatibleSettings()
    {
        foreach (var uri in new[] { "javascript:alert(1)", "https://rp.example/cb?%63ode=a", "file:///callback" })
            Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", RedirectUri = new(uri) }));
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", SessionBinding = new("short") }));
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", ClientSecret = new("") }));
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", AuthenticationMethod = ClientAuthenticationMethod.ClientSecretPost }));
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", RedirectUri = new("https://rp.example/cb#unsafe") }));
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", RedirectUri = new("http://rp.example/cb") }));
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", Endpoints = new() { Authorization = new("http://unsafe.example") } }));
    }

    [Fact]
    public async Task UriBuilderAndSessionStorageAsync()
    {
        var storage = new MemoryAuthRequestStorage();
        var client = new DirectClient(new()
        {
            Issuer = Issuer,
            ClientId = "rp +",
            ClientSecret = new("secret"),
            RedirectUri = new("https://rp.example/cb?lang=fr"),
            AuthRequestStorage = storage,
            Scope = Scope.Parse("openid profile"),
            Endpoints = new() { Jwks = new("https://issuer.example/keys"), Authorization = new("https://issuer.example/sign-in?max_age=0&st%61te=old&CLIENT_ID=old&theme=dark&lang=en") }
        });
        var ct = TestContext.Current.CancellationToken;
        foreach (var name in new[] { "", "client_ID", "scope", "request_uri", "bad.key" })
            await Assert.ThrowsAsync<ArgumentException>(() => client.LoginAsync(new() { ExtraParameters = new Dictionary<string, string> { { name, "x" } } }, ct));
        var result = await client.LoginAsync(new() { ExtraParameters = new Dictionary<string, string> { { "lang", "fr" } } }, ct);
        var record = Assert.IsType<AuthRequestRecord>(await storage.TakeAsync(client.RequestKey(result.State), ct));
        Assert.Equal(0, record.MaxAge.Value);
        var other = new DirectClient(new() { Issuer = Issuer, ClientId = "rp +", AuthRequestStorage = storage });
        Assert.NotEqual(client.RequestKey(result.State), other.RequestKey(result.State));
        var fields = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(result.Url.Query[1..])).ToDictionary(StringComparer.OrdinalIgnoreCase);
        Assert.Equal("rp +", fields["client_id"]);
        Assert.Equal("https://rp.example/cb?lang=fr", fields["redirect_uri"]);
        Assert.Equal("dark", fields["theme"]);
        Assert.Equal("fr", fields["lang"]);
        Assert.Equal(result.State, fields["state"]);
        Assert.Equal(Pkce.Challenge(record.CodeVerifier), fields["code_challenge"]);
        Assert.DoesNotContain(record.CodeVerifier.Expose(), result.Url.OriginalString, StringComparison.Ordinal);
        Assert.Equal("openid profile", fields["scope"]);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.LoginAsync(cancellationToken: new(true)));
    }

    [Fact]
    public async Task FixedParametersAreSnapshottedAndOverridable()
    {
        var ct = TestContext.Current.CancellationToken;
        var fixedFields = new Dictionary<string, string> { ["lang"] = "en", ["theme"] = "dark" };
        var endpoints = new AuthorizationServerEndpoints { Authorization = new(Issuer, "login"), Jwks = new(Issuer, "keys") };
        var client = new DirectClient(new() { Issuer = Issuer, ClientId = "rp", Endpoints = endpoints, AuthorizationParameters = fixedFields });
        fixedFields.Clear();
        var login = await client.LoginAsync(new() { ExtraParameters = new Dictionary<string, string> { ["lang"] = "fr" } }, ct);
        var fields = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(login.Url.Query[1..])).ToDictionary(StringComparer.Ordinal);
        Assert.Equal("dark", fields["theme"]);
        Assert.Equal("fr", fields["lang"]);
        fixedFields["state"] = "invalid";
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", AuthorizationParameters = fixedFields }));
        var empty = System.Text.Json.JsonElement.Parse("""{"keys":[]}""");
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", IdTokenKeys = empty }));
        Assert.Throws<ArgumentException>(() => new DirectClient(new() { Issuer = Issuer, ClientId = "rp", IdTokenKeys = empty, Endpoints = endpoints }));
    }
}
