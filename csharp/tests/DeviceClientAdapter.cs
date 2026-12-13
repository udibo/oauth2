using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class DeviceClientAdapter
{
    private sealed class Handler(ManualClock clock) : HttpMessageHandler
    {
        internal int Calls;
        internal readonly TaskCompletionSource Waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (request.RequestUri!.AbsolutePath == "/start")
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
}
