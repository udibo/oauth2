using System.Text.Json;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class IssuerKeyCacheCases
{
    private sealed class Handler : HttpMessageHandler
    {
        internal TaskCompletionSource Ready { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Calls;
        internal string Document = """{"keys":[{"kty":"EC","crv":"P-256","kid":"first","alg":"ES256"}]}""";
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Calls);
            await Ready.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return new() { Content = new StringContent(Document) };
        }
    }

    [Fact]
    public async Task CancellationRotationAndFailureBackoffAsync()
    {
        using var handler = new Handler();
        using var client = new HttpClient(handler, false);
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var cache = new IssuerKeyCache(new(client, clock, null), new Uri("https://issuer.example/keys"), clock);
        var first = JsonElement.Parse("""{"kid":"first","alg":"ES256"}""");
        var next = JsonElement.Parse("""{"kid":"next","alg":"ES256"}""");
        var token = TestContext.Current.CancellationToken;
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(token);
        var wait = cache.GetAsync(first, cancelled.Token);
        var shared = cache.GetAsync(first, token);
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wait);
        handler.Ready.SetResult();
        var keys = await shared.ConfigureAwait(true);
        Assert.Equal(keys, await cache.GetAsync(next, token));
        Assert.Equal(1, handler.Calls);
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(keys, await cache.GetAsync(first, token));
        handler.Document = "{}";
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => cache.GetAsync(next, token));
        Assert.Equal(keys, await cache.GetAsync(first, token));
        Assert.Equal(2, handler.Calls);
        clock.Advance(TimeSpan.FromHours(1));
        for (var i = 0; i < 2; i++) await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => cache.GetAsync(first, token));
        Assert.Equal(3, handler.Calls);
        clock.Advance(TimeSpan.FromSeconds(30));
        handler.Document = """{"keys":[{"kid":"next"}]}""";
        Assert.Equal("next", (await cache.GetAsync(next, token))[0].GetProperty("kid").GetString());
        Assert.Equal(4, handler.Calls);
    }
}
