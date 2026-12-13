using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;
namespace Udibo.OAuth2.Tests;

public sealed class BffCookiesTests
{
    private static HttpRequestMessage Request(string header)
    {
        var request = new HttpRequestMessage();
        request.Headers.TryAddWithoutValidation("Cookie", header);
        return request;
    }
    [Fact]
    public void Headers()
    {
        foreach (var item in JsonNode.Parse(Replay.Load("vectors", "bff-cookie-header.json"))!["cases"]!.AsArray())
        {
            using var request = Request((string)item!["cookie"]!);
            Assert.Equal((string?)item["value"], BffCookies.Read(request, (string)item["cookie_name"]!));
        }
    }
    [Fact]
    public async Task Pending()
    {
        var ct = TestContext.Current.CancellationToken;
        var data = JsonNode.Parse(Replay.Load("vectors", "bff-auth-request-cookie.json"))!;
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeMilliseconds((long)data["now_ms"]!));
        using var factory = new EncryptedCookieAuthRequestStorage(new((string)data["secret"]!), (string)data["key_context"]!, clock: clock);
        foreach (var sealedCase in data["sealed"]!.AsObject())
        {
            using var request = Request(factory.CookieName + "=" + sealedCase.Value);
            using var response = new HttpResponseMessage();
            var handle = factory.ForRequest(request, response);
            foreach (var row in data["pending"]!.AsObject())
            {
                var actual = await handle.GetAsync(row.Key, ct);
                Assert.True(JsonNode.DeepEquals(row.Value, actual?.ToStored().ExposeJson()), sealedCase.Key);
            }
            var attempts = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => handle.TakeAsync("state-1", ct), ct)));
            Assert.Single(attempts, x => x != null);
            Assert.Single(response.Headers.GetValues("Set-Cookie"));
            await handle.ClearAsync(ct);
            Assert.Contains("Max-Age=0", response.Headers.GetValues("Set-Cookie").Last(), StringComparison.Ordinal);
        }
    }
    [Fact]
    public async Task ConfigurationAndRollback()
    {
        var ct = TestContext.Current.CancellationToken;
        var material = new Secret("random-test-key-0123456789");
        Assert.Throws<ArgumentException>(() => new EncryptedCookieAuthRequestStorage(new("short")));
        Assert.Throws<ArgumentException>(() => new EncryptedCookieAuthRequestStorage(material, ""));
        foreach (var options in new BffCookieOptions[] { new() { Path = "a" }, new() { Domain = "bad;part" }, new() { Secure = false, SameSite = BffSameSite.None }, new() { Secure = false, Name = "__Secure-bad" }, new() { Name = "__host-test", Domain = "example.com" }, new() { Name = "bad name" } })
            Assert.Throws<ArgumentException>(() => new EncryptedCookieAuthRequestStorage(material, cookie: options));
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var factory = new EncryptedCookieAuthRequestStorage(material, clock: clock, cookie: new() { Domain = "example.com" });
        using var request = Request(factory.CookieName + "=bad");
        using var response = new HttpResponseMessage();
        var handle = factory.ForRequest(request, response);
        var value = new AuthRequestRecord(new("verifier"), clock.GetUtcNow());
        await Assert.ThrowsAsync<ArgumentException>(() => handle.SetAsync(Secret.Placeholder, value, ct));
        await handle.SetAsync("old", value, ct);
        var large = new AuthRequestRecord(new("verifier"), clock.GetUtcNow()) { ReturnTo = new string('a', 5000) };
        await Assert.ThrowsAsync<InvalidOperationException>(() => handle.SetAsync("new", large, ct));
        Assert.Same(value, await handle.GetAsync("old", ct));
        Assert.Null(await handle.GetAsync("new", ct));
        await handle.DeleteAsync("old", ct);
        Assert.Null(await handle.GetAsync("old", ct));
    }
}
