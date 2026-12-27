using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;
namespace Udibo.OAuth2.Tests;

public sealed class CookieSessionTests
{
    [Fact]
    public async Task SharedSessions()
    {
        var ct = TestContext.Current.CancellationToken;
        var vectors = JsonNode.Parse(Replay.Load("vectors", "bff-session-cookie.json"))!;
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeMilliseconds((long)vectors["now_ms"]!));
        using var store = new EncryptedCookieSessionStore(new((string)vectors["secret"]!), (string)vectors["key_context"]!, clock: clock);
        foreach (var (key, expected) in new[] { ("sealed", "session"), ("sealed_minimal", "minimal"), ("sealed_upgrade", "upgrade") })
            foreach (var item in vectors[key]!.AsObject())
            {
                var cookie = new Secret((string)item.Value!);
                var session = await store.ReadAsync(cookie, ct);
                Assert.NotNull(session);
                Assert.True(JsonNode.DeepEquals(vectors[expected], session.ToStored().ExposeJson()), item.Key);
                var renewed = await store.UpdateAsync(cookie, session, ct);
                var reopened = await store.ReadAsync(renewed, ct);
                Assert.NotNull(reopened);
                Assert.True(JsonNode.DeepEquals(vectors[expected], reopened.ToStored().ExposeJson()), item.Key);
            }
    }

    [Fact]
    public async Task PersistenceBoundary()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var original = new Secret("random-old-key-material");
        var current = new Secret("random-new-key-material");
        using var old = new EncryptedCookieSessionStore(original, clock: clock);
        using var rotated = new EncryptedCookieSessionStore(current, previousSecrets: [original], clock: clock);
        Assert.Throws<ArgumentException>(() => new EncryptedCookieSessionStore(current, previousSecrets: [new("short")]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EncryptedCookieSessionStore(current, maxAge: TimeSpan.Zero));
        var user = new JsonObject { ["name"] = "Ada", ["sid"] = "provider-session" };
        var session = new SessionData(new(new("test-access"), TokenScheme.Bearer) { IdToken = new(new string('a', 4100)) }, clock.GetUtcNow())
        { User = user, Subject = "op-user", Issuer = "https://example.org", Sid = new("provider-session"), RefreshToken = new("test-refresh") };
        user["name"] = "changed";
        session.User!["name"] = "again";
        var first = await old.CreateAsync(session, ct);
        var read = await rotated.ReadAsync(first, ct);
        Assert.NotNull(read);
        Assert.Null(read.Tokens.IdToken);
        Assert.Equal("op-user", read.Subject);
        Assert.Equal("provider-session", read.Sid!.Expose());
        Assert.Equal(Secret.Placeholder, (string?)read.User!["sid"]);
        Assert.DoesNotContain("provider-session", read.ToString(), StringComparison.Ordinal);
        Assert.Equal("https://example.org", read.Issuer);
        Assert.Equal("Ada", (string?)read.User!["name"]);
        Assert.DoesNotContain("test-refresh", read.ToString(), StringComparison.Ordinal);
        var fresh = await rotated.UpdateAsync(first, read, ct);
        Assert.Null(await old.ReadAsync(fresh, ct));
        await rotated.DestroyAsync(fresh, ct);
        clock.Advance(rotated.MaxAge + TimeSpan.FromMilliseconds(1));
        Assert.Null(await rotated.ReadAsync(fresh, ct));
        Assert.Throws<JsonException>(() => StoredSessionData.FromJson(new()));
        Assert.Throws<JsonException>(() => StoredSessionData.FromJson(new(new JsonNodeOptions { PropertyNameCaseInsensitive = true })));
        var bad = read.ToStored().ExposeJson();
        bad["createdAt"] = 1;
        bad["updatedAt"] = false;
        Assert.Throws<JsonException>(() => StoredSessionData.FromJson(bad));
    }
}
