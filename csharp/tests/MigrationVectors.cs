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

    [Fact]
    public async Task LegacyHashCases()
    {
        var ct = TestContext.Current.CancellationToken;
        var vectors = JsonElement.Parse(Replay.Load("vectors", "legacy-password-hashes.json"));
        foreach (var verifier in new[] { LegacyPasswordVerifier.Bcrypt(), LegacyPasswordVerifier.Argon2(), LegacyPasswordVerifier.Scrypt() })
        {
            foreach (var row in vectors.GetProperty(verifier.Id).EnumerateArray())
            {
                var password = new Secret(row.GetProperty("password").GetString()!);
                var encoded = new Secret(row.GetProperty("hash").GetString()!);
                Assert.True(verifier.CanVerify(encoded), row.GetProperty("name").GetString());
                bool expected = row.GetProperty("matches").GetBoolean();
                bool result = password.Expose().Length == 0 ? await verifier.CheckHashAsync(password, encoded, ct) : await verifier.VerifyAsync(password, encoded, ct);
                Assert.True(expected == result, row.GetProperty("name").GetString());
                if (password.Expose().Length == 0) Assert.False(await verifier.VerifyAsync(password, encoded, ct));
            }
        }
    }

    [Fact]
    public async Task WorkerCapacityIsHeldThroughCancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        var verifier = new LegacyPasswordVerifier("test", 1, _ => _ =>
        {
            started.TrySetResult();
            return release.Wait(TimeSpan.FromSeconds(10), ct);
        });
        var password = new Secret("test password");
        var hash = new Secret("test record");
        var work = verifier.VerifyAsync(password, hash, cancellation.Token);
        try
        {
            await started.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
            await cancellation.CancelAsync();
            await Assert.ThrowsAsync<PasswordNotCheckedException>(() => verifier.VerifyAsync(password, hash, ct));
        }
        finally { release.Set(); }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => work);
        Assert.True(await verifier.VerifyAsync(password, hash, ct));
    }

    [Fact]
    public async Task BclDigestFormats()
    {
        var ct = TestContext.Current.CancellationToken;
        var verifier = LegacyPasswordVerifier.Pbkdf2();
        var password = new Secret("test password");
        foreach (var name in new[] { "sha1", "sha256", "sha512" })
        {
            var algorithm = new System.Security.Cryptography.HashAlgorithmName(name.ToUpperInvariant());
            var bytes = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(password.Expose(), "salt"u8, 20, algorithm, 32);
            var b64 = Convert.ToBase64String(bytes);
            var id = name == "sha1" ? "pbkdf2" : "pbkdf2-" + name;
            foreach (string record in new[] { $"pbkdf2_{name}$20$salt${b64}", $"$pbkdf2-{name}$i=20$c2FsdA${b64}", $"${id}$20$c2FsdA${b64.TrimEnd('=').Replace('+', '.')}" })
                Assert.True(await verifier.VerifyAsync(password, new Secret(record), ct));
        }
        foreach (string input in new[] { "20", "0x14", "0b10100", "0o24", "2e1" }) Assert.Equal(20, LegacyPasswordVerifier.Iterations(input));
        foreach (string input in new[] { "0xZ", "0xffffffff", "2e20", "2.2", "10\0" }) Assert.Equal(0, LegacyPasswordVerifier.Iterations(input));
    }
}
