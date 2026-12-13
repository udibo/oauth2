using System.Net;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ResourceRequestAdapter
{
    private static readonly Uri Issuer = new("https://issuer.example");
    private sealed class Handler : HttpMessageHandler
    {
        internal readonly List<string> Proofs = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Proofs.Add(request.Headers.GetValues("DPoP").Single());
            if (Proofs.Count == 1)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.Add("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"");
                challenge.Headers.Add("DPoP-Nonce", "retry");
                return Task.FromResult(challenge);
            }
            return Task.FromResult(new HttpResponseMessage());
        }
    }

    [Fact]
    public async Task NonceRetryScrubsBothMessagesAsync()
    {
        using var handler = new Handler();
        using var http = new HttpClient(handler, false);
        using var key = DpopKey.Generate();
        var storage = new MemoryTokenStorage();
        var ct = TestContext.Current.CancellationToken;
        await storage.SetAsync(new(new("access"), TokenScheme.DPoP), ct);
        var client = new DirectClient(new() { Issuer = Issuer, ClientId = "rp", TrustedHttpClient = http, TokenStorage = storage, ProofKey = key });
        var sent = new List<HttpRequestMessage>();
        HttpRequestMessage Create()
        {
            var message = new HttpRequestMessage(HttpMethod.Get, Issuer);
            sent.Add(message);
            return message;
        }
        using var response = await client.SendAsync(Create, ct);
        Assert.Equal(2, handler.Proofs.Count);
        Assert.NotEqual(handler.Proofs[0], handler.Proofs[1]);
        Assert.All(sent, request =>
        {
            Assert.False(request.Headers.Contains("Authorization"));
            Assert.False(request.Headers.Contains("DPoP"));
        });
        Assert.False(DirectClient.Challenge("Bearer error_description=\"escaped\\\" , error=invalid_token", "Bearer", "invalid_token"));
        Assert.False(DirectClient.Challenge("Basic, error=invalid_token", "Bearer", "invalid_token"));
    }

    private sealed class ProfileHandler : HttpMessageHandler
    {
        internal string? Body;
        internal TaskCompletionSource<HttpResponseMessage>? Delayed;
        internal readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            if (Delayed is not null)
            {
                Started.SetResult();
                return Delayed.Task.WaitAsync(cancellationToken);
            }
            if (Body is null) throw new HttpRequestException();
            return Task.FromResult(new HttpResponseMessage { Content = new StringContent(Body) });
        }
    }

    [Fact]
    public async Task UserInfoAdapterChecksStoredSubjectAndPreservesCancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        using var handler = new ProfileHandler();
        using var http = new HttpClient(handler, false);
        var storage = new MemoryTokenStorage();
        var client = new DirectClient(new()
        {
            Issuer = Issuer,
            ClientId = "rp",
            TrustedHttpClient = http,
            TokenStorage = storage,
            Endpoints = new() { UserInfo = new(Issuer, "userinfo") }
        });
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.GetUserInfoAsync(ct));
        await storage.SetAsync(new(new("access"), TokenScheme.Bearer) { IdToken = new("header.eyJzdWIiOiJhIn0.signature") }, ct);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetUserInfoAsync(new(true)));
        var failure = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.GetUserInfoAsync(ct));
        Assert.Equal(ErrorCode.TemporarilyUnavailable, failure.Code);
        handler.Body = """{"sub":"b"}""";
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.GetUserInfoAsync(ct));
        handler.Body = """{"sub":"a"}""";
        Assert.Equal("a", (await client.GetUserInfoAsync(ct)).GetProperty("sub").GetString());
        var refused = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.VerifyIdTokenAsync(new("invalid"), ct));
        Assert.Equal(ErrorCode.ServerError, refused.Code);
        Assert.Equal("The ID token did not verify.", refused.Message);
        handler.Delayed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var stale = client.GetUserInfoAsync(ct);
        await handler.Started.Task.WaitAsync(ct);
        await client.LogoutAsync(cancellationToken: ct);
        using var late = new HttpResponseMessage { Content = new StringContent(handler.Body) };
        handler.Delayed.SetResult(late);
        var superseded = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => stale);
        Assert.Equal(ErrorCode.InvalidGrant, superseded.Code);
    }
}
