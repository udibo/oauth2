using System.Text.Json;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class Values
{
    [Fact]
    public void ScopeVectors()
    {
        using var data = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", "scope.json")));
        var rows = data.RootElement.GetProperty("cases").EnumerateArray();
        Assert.NotEmpty(rows);
        foreach (var row in rows)
        {
            var text = row.GetProperty("input").GetString()!;
            var expected = row.GetProperty("tokens");
            if (expected.ValueKind == JsonValueKind.Null)
            {
                Assert.Throws<FormatException>(() => Scope.Parse(text));
                Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<Scope>(JsonSerializer.Serialize(text)));
                continue;
            }
            var tokens = expected.EnumerateArray().Select(value => value.GetString()!).ToArray();
            var scope = Scope.Parse(text);
            Assert.Equal(tokens, scope.Tokens);
            Assert.Equal(string.Join(' ', tokens), scope.ToString());
            Assert.Equal(scope, JsonSerializer.Deserialize<Scope>(JsonSerializer.Serialize(scope)));
            Assert.True(scope == Scope.Parse(string.Join(' ', tokens.Reverse())));
            Assert.False(scope != Scope.Parse(text));
            Assert.False(((System.Collections.ICollection)scope.Tokens).SyncRoot is string[]);
            Assert.Equal(scope.GetHashCode(), Scope.Parse(string.Join(' ', tokens.Reverse())).GetHashCode());
            Assert.True(scope.Equals((object)scope.Union(scope)));
            Assert.True(scope.Contains(scope.Intersect(scope)));
            Assert.Equal(Scope.Parse(""), scope.Except(scope));
        }
    }

    [Fact]
    public void RejectsNonStringJson() => Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<Scope>("123"));

    [Fact]
    public void ConcurrentAdvancesAreAtomic()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        Assert.Equal(TimeZoneInfo.Utc, clock.LocalTimeZone);
        long start = clock.GetTimestamp();
        Parallel.For(0, 1000, _ => clock.Advance(TimeSpan.FromMilliseconds(1)));
        Assert.Equal(TimeSpan.FromSeconds(1), clock.GetElapsedTime(start));
        Assert.Equal(DateTimeOffset.UnixEpoch.AddSeconds(1), clock.GetUtcNow());
        clock.Set(DateTimeOffset.UnixEpoch);
        Assert.Equal(DateTimeOffset.UnixEpoch, clock.GetUtcNow());
        Assert.Equal(TimeSpan.FromSeconds(1), clock.GetElapsedTime(start));
        Assert.Equal(0, new ManualClock().GetTimestamp());
        Assert.Throws<ArgumentOutOfRangeException>(() => clock.Advance(TimeSpan.FromSeconds(-1)));
    }
}
