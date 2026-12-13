using System.Text.Json;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class MfaVectors
{
    [Fact]
    public void TotpCases()
    {
        var data = JsonElement.Parse(Replay.Load("vectors", "totp.json"));
        var rows = data.GetProperty("cases").EnumerateArray();
        Assert.NotEmpty(rows);
        foreach (var row in rows)
        {
            var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(row.GetProperty("time").GetInt64()));
            var algorithm = row.GetProperty("algorithm").GetString() switch { "SHA-1" => TotpAlgorithm.Sha1, "SHA-256" => TotpAlgorithm.Sha256, "SHA-512" => TotpAlgorithm.Sha512, _ => throw new FormatException() };
            var period = row.GetProperty("period_seconds").GetInt32();
            var totp = new Totp(clock, algorithm, row.GetProperty("digits").GetInt32(), period);
            var expected = row.GetProperty("code").GetString();
            if (row.TryGetProperty("secret_hex", out var hex))
            {
                var key = Convert.FromHexString(hex.GetString()!);
                Assert.Equal(expected, totp.GenerateCode(key).Expose());
                Assert.Equal(clock.GetUtcNow().ToUnixTimeSeconds() / period, totp.VerifyBytes(key, new(expected!)));
            }
            else
            {
                var key = new Secret(row.GetProperty("secret_base32").GetString()!);
                Assert.Equal(expected, totp.GenerateCode(key).Expose());
                Assert.Equal(clock.GetUtcNow().ToUnixTimeSeconds() / period, totp.Verify(key, new(expected!)));
            }
        }
    }

    [Fact]
    public void RecoveryCases()
    {
        var data = JsonElement.Parse(Replay.Load("vectors", "recovery-codes.json"));
        Assert.Equal(RecoveryCodes.Length, data.GetProperty("normalized_length").GetInt32());
        var rows = data.GetProperty("cases").EnumerateArray();
        Assert.NotEmpty(rows);
        foreach (var row in rows)
        {
            var code = new Secret(row.GetProperty("input").GetString()!);
            Assert.Equal(row.GetProperty("normalized").GetString(), RecoveryCodes.Normalize(code).Expose());
            Assert.Equal(row.GetProperty("hash").GetString(), RecoveryCodes.Hash(code));
        }
        var set = RecoveryCodes.Generate();
        var alphabet = data.GetProperty("alphabet").GetString()!;
        foreach (var code in set.Codes)
        {
            Assert.Matches(data.GetProperty("format").GetString()!, code.Expose());
            Assert.All(RecoveryCodes.Normalize(code).Expose(), c => Assert.Contains(c, alphabet));
        }
        Assert.Equal(1, RecoveryCodes.Verify(set.Codes[1], set.Hashes));
        Assert.Null(RecoveryCodes.Verify(new(""), set.Hashes));
    }

    [Fact]
    public void EnrollmentKeyAndUriAreRedacted()
    {
        var totp = new Totp();
        var key = Totp.GenerateSecret();
        Assert.Equal(20, Totp.DecodeSecret(key).Length);
        var uri = totp.BuildEnrollmentUri(key, "A B", "user@example.org");
        Assert.StartsWith("otpauth://totp/A%20B:user%40example.org?", uri.Expose(), StringComparison.Ordinal);
        Assert.Equal(Secret.Placeholder, uri.ToString());
        Assert.Null(totp.Verify(key, new("xx")));
        Assert.Throws<FormatException>(() => Totp.DecodeSecret(new("A")));
        Assert.Throws<FormatException>(() => Totp.DecodeSecret(new("?")));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Totp(digits: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Totp(algorithm: (TotpAlgorithm)42));
    }
}
