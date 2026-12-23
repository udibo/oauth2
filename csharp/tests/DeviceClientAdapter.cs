using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class DeviceClientAdapter
{
    private sealed class Handler(ManualClock clock) : HttpMessageHandler
    {
        internal int Calls;
        internal string Response = """{"active":false}""";

        internal string? Form;

        private async Task<HttpResponseMessage> InspectAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal("Basic", request.Headers.Authorization?.Scheme);
            var content = Assert.IsType<FormUrlEncodedContent>(request.Content);
            Form = await content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return new HttpResponseMessage() { Content = new StringContent(Response) };
        }

        internal readonly TaskCompletionSource Waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (request.RequestUri!.AbsolutePath == "/inspect")
            {
                return InspectAsync(request, cancellationToken);
            }
            if (request.RequestUri.AbsolutePath == "/start")
            {
                clock.Advance(TimeSpan.FromSeconds(2));
                return Task.FromResult(new HttpResponseMessage() { Content = new StringContent("""{"device_code":"device","user_code":"user","interval":7,"expires_in":60,"verification_uri":"https://issuer.example/verify","verification_uri_complete":"https://issuer.example/verify?user_code=user"}""") });
            }
            if (request.RequestUri.AbsolutePath == "/revoke") return Task.FromResult(new HttpResponseMessage());
            if (Calls == 2)
            {
                Waiting.SetResult();
                return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.BadRequest) { Content = new StringContent("""{"error":"slow_down"}""") });
            }
            return Task.FromResult(new HttpResponseMessage() { Content = new StringContent("""{"access_token":"approved"}""") });
        }
    }
    [Fact]
    public async Task DeviceLifetimeAndCancellationAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var handler = new Handler(clock);
        using var http = new HttpClient(handler, false);
        Uri issuer = new("https://issuer.example");
        var client = new DirectClient(new()
        {
            Issuer = issuer,
            ClientId = "rp",
            Clock = clock,
            TrustedHttpClient = http,
            Endpoints = new() { DeviceAuthorization = new(issuer, "start"), Token = new(issuer, "token"), Jwks = new(issuer, "keys"), Revocation = new(issuer, "revoke") }
        });
        var ct = TestContext.Current.CancellationToken;
        var device = await client.StartDeviceAuthorizationAsync(Scope.Parse("openid"), ct);
        Assert.Equal(60, device.ExpiresAt.ToUnixTimeSeconds());
        Assert.Equal(TimeSpan.FromSeconds(7), device.Interval);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var polling = client.PollDeviceTokenAsync(device, cancellation.Token);
        await handler.Waiting.Task.WaitAsync(ct);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => polling);
        var bundle = await client.PollDeviceTokenAsync(device, ct);
        await client.RevokeAsync(bundle.AccessToken, TokenTypeHint.AccessToken, ct);
        await Assert.ThrowsAsync<ArgumentException>(() => client.RevokeAsync(bundle.AccessToken, default(TokenTypeHint), ct));
        clock.Set(device.ExpiresAt);
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.PollDeviceTokenAsync(device, ct));
        Assert.Equal(4, handler.Calls);
    }

    [Fact]
    public async Task IntrospectionRequiresConfidentialConfigurationAndTypedFlag()
    {
        var ct = TestContext.Current.CancellationToken;
        using var handler = new Handler(new ManualClock(DateTimeOffset.UnixEpoch));
        using var http = new HttpClient(handler, false);
        DirectClient Client(Secret? secret, bool configured = true) => new(new()
        {
            Issuer = new("https://issuer.example"),
            ClientId = "rp",
            ClientSecret = secret,
            TrustedHttpClient = http,
            Endpoints = new() { Introspection = configured ? new("https://issuer.example/inspect") : null }
        });
        Secret token = new("opaque");
        await Assert.ThrowsAsync<InvalidOperationException>(() => Client(null).IntrospectAsync(token, cancellationToken: ct));
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => Client(new("key"), false).IntrospectAsync(token, cancellationToken: ct));
        var client = Client(new("key"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.IntrospectAsync(new(""), cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => client.IntrospectAsync(token, default(TokenTypeHint), ct));
        Assert.Equal(0, handler.Calls);
        var claims = await client.IntrospectAsync(token, TokenTypeHint.AccessToken, ct);
        Assert.Equal("token=opaque&token_type_hint=access_token", handler.Form);
        Assert.False(claims.GetProperty("active").GetBoolean());
        handler.Response = """{"active":true}""";
        Assert.True((await client.IntrospectAsync(token, cancellationToken: ct)).GetProperty("active").GetBoolean());
        Assert.Equal("token=opaque", handler.Form);
        handler.Response = """{"active":"false"}""";
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.IntrospectAsync(token, cancellationToken: ct));
    }
}
