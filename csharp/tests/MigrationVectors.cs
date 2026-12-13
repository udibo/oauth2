using System.Text.Json;
using Udibo.OAuth2.Identity;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class MigrationVectors
{
    [Fact]
    public void PhcCases()
    {
        foreach (var row in JsonElement.Parse(Replay.Load("vectors", "phc.json")).GetProperty("cases").EnumerateArray())
        {
            var parsed = PhcHash.Parse(new(row.GetProperty("input").GetString()!));
            var expected = row.GetProperty("result");
            if (expected.ValueKind == JsonValueKind.Null) { Assert.Null(parsed); continue; }
            Assert.NotNull(parsed);
            Assert.Equal(expected.GetProperty("id").GetString(), parsed.Id);
            Assert.Equal(expected.TryGetProperty("version", out var version) ? version.GetInt64() : null, parsed.Version);
            var parameters = expected.GetProperty("params");
            Assert.Equal(parameters.EnumerateObject().Count(), parsed.Parameters.Count);
            foreach (var pair in parameters.EnumerateObject()) Assert.Equal(pair.Value.GetString(), parsed.Parameters[pair.Name]);
            Assert.Equal(expected.TryGetProperty("salt_hex", out var salt) ? salt.GetString() : null, Hex(parsed.Salt));
            Assert.Equal(expected.TryGetProperty("hash_hex", out var hash) ? hash.GetString() : null, Hex(parsed.Hash));
        }
        static string? Hex(Secret? secret) => secret == null ? null : Convert.ToHexStringLower(Convert.FromBase64String(secret.Expose()));
    }
}
