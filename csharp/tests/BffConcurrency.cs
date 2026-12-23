using System.Net;
using System.Text;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class BffConcurrency
{
    private sealed class Issuer : HttpMessageHandler
    {
        internal int Rotations;
        internal bool Refuse;
        internal readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            static HttpResponseMessage Json(string text, HttpStatusCode status = HttpStatusCode.OK) =>
                new(status) { Content = new StringContent(text, Encoding.UTF8, "application/json") };
            if (request.RequestUri!.Host == "api.example")
            {
                var response = Json("{}");
                response.Headers.Add("Access-Control-Allow-Origin", "*");
                response.Headers.Add("Cache-Control", "public, private=\"Accept\"");
                return response;
            }
            if (request.Method == HttpMethod.Get)
                return Json("""{"issuer":"https://op.example","token_endpoint":"https://op.example/token"}""");
            Interlocked.Increment(ref Rotations);
            Started.TrySetResult();
            await Release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            if (Refuse) return Json("""{"error":"invalid_grant"}""", HttpStatusCode.BadRequest);
            return Json("""{"access_token":"fresh","expires_in":3600,"token_type":"Bearer","refresh_token":"new"}""");
        }
    }

    private static Bff Create(ISessionStore store, TimeProvider clock, HttpClient http) => new(new()
    {
        Clock = clock,
        Origin = new("https://app.example"),
        Issuer = new("https://op.example"),
        ClientId = "browser",
        Sessions = store,
        TrustedHttpClient = http,
        Pending = new MemoryAuthRequestStorage(clock, shared: true),
        Proxy = new() { Upstream = new("https://api.example"), TrustedHttpClient = http }
    });
    private static SessionData Initial(TimeProvider clock) =>
        new(new(new("old"), TokenScheme.Bearer) { AccessTokenExpiresAt = clock.GetUtcNow() }, clock.GetUtcNow()) { RefreshToken = new("initial") };

    private static async Task<HttpResponseMessage> SendAsync(Bff bff, Secret cookie, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://app.example/api/items");
        request.Headers.Add("Cookie", "__Host-oauth2_session=" + cookie.Expose());
        request.Headers.Add("x-csrf", "1");
        return await bff.HandleAsync(request, ct).ConfigureAwait(false);
    }

    [Fact]
    public async Task CancelledWaiterAndLateCookieAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var sessions = new EncryptedCookieSessionStore(Pkce.GenerateVerifier(), clock: clock);
        using var handler = new Issuer();
        using var http = new HttpClient(handler, false);
        var bff = Create(sessions, clock, http);
        var cookie = await sessions.CreateAsync(Initial(clock), ct);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var first = SendAsync(bff, cookie, cancel.Token);
        await handler.Started.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        var other = SendAsync(bff, cookie, ct);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        handler.Release.SetResult();
        using var answer = await other.ConfigureAwait(true);
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Null(answer.RequestMessage);
        Assert.False(answer.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.True(answer.Headers.CacheControl!.Private);
        Assert.Empty(answer.Headers.CacheControl.PrivateHeaders);
        using var late = await SendAsync(bff, cookie, ct);
        Assert.Equal(answer.Headers.GetValues("Set-Cookie"), late.Headers.GetValues("Set-Cookie"));
        Assert.Equal(1, handler.Rotations);
        clock.Advance(TimeSpan.FromSeconds(10));
        handler.Refuse = true;
        using var expired = await SendAsync(bff, cookie, ct);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        Assert.Equal(2, handler.Rotations);
    }

    [Fact]
    public async Task ConcurrentWriterBeatsRefusedRefreshAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var sessions = new MemorySessionStore(clock);
        using var handler = new Issuer { Refuse = true };
        using var http = new HttpClient(handler, false);
        var bff = Create(sessions, clock, http);
        var cookie = await sessions.CreateAsync(Initial(clock), ct);
        var pending = SendAsync(bff, cookie, ct);
        await handler.Started.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await sessions.UpdateAsync(cookie, Initial(clock) with { RefreshToken = new("winner") }, ct);
        handler.Release.SetResult();
        using var response = await pending.ConfigureAwait(true);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("winner", (await sessions.ReadAsync(cookie, ct))!.RefreshToken!.Expose());
    }
}
