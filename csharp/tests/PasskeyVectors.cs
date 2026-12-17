using System.Text.Json;
using Udibo.OAuth2.Identity;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class PasskeyVectors
{
    [Fact]
    public void AuthenticatorBytes()
    {
        foreach (var row in JsonElement.Parse(Replay.Load("vectors", "passkey-authenticator-data.json")).GetProperty("cases").EnumerateArray())
        {
            var bytes = Convert.FromHexString(row.GetProperty("authenticator_data").GetString()!);
            var expected = row.GetProperty("expected").GetProperty("rust");
            if (expected.TryGetProperty("refused", out _)) Assert.Throws<FormatException>(() => AuthenticatorData.Parse(bytes));
            else Assert.Equal(expected.GetProperty("credential_public_key").GetString(), Convert.ToHexStringLower(AuthenticatorData.Parse(bytes).Credential!.PublicKey));
        }
    }

    [Fact]
    public void BoundedReader()
    {
        foreach (string input in new[] { "18", "1900", "1a", "1b", "1c", "c0", "9f", "5840", "9841", "a18000", "a201020103", "61ff", "f8", "fa00000000", "1817", "190001", "1a00000001", "1b0000000000000001", "1bffffffffffffffff", "62c2a3", string.Concat(Enumerable.Repeat("81", 18)) + "00" })
            Assert.Throws<FormatException>(() => new PasskeyCbor(Convert.FromHexString(input), true).Read());
        var map = PasskeyCbor.Map(Convert.FromHexString("a2616184f4f5f6f9ffff2040"), false);
        Assert.Equal(2, map.Count);
        Assert.Throws<FormatException>(() => PasskeyCbor.Map([0xa0, 0], false));
        var data = new byte[38];
        data[32] = 0x80;
        Assert.Throws<FormatException>(() => AuthenticatorData.Parse(data));
        data[^1] = 0xa0;
        Assert.Null(AuthenticatorData.Parse(data).Credential);
    }
    [Fact]
    public async Task Ceremonies()
    {
        foreach (var row in JsonElement.Parse(Replay.Load("vectors", "passkey-ceremonies.json")).GetProperty("cases").EnumerateArray())
        {
            var clock = new Testing.ManualClock(DateTimeOffset.UnixEpoch.AddDays(20000));
            var store = new MemoryPasskeyStore();
            var challenges = new MemoryPasskeyChallengeStore(clock);
            var service = new PasskeyService(new() { Store = store, Challenges = challenges, Clock = clock, RequireUserVerification = row.Text("user_verification") == "required" });
            var expected = row.GetProperty("expected");
            var r = row.GetProperty("relying_party");
            PasskeyRelyingParty Configure() => new(r.Text("id")!, "Example", r.GetProperty("origins").EnumerateArray().Select(o => o.GetString()!));
            if (expected.TryGetProperty("configuration_refused", out _)) { Assert.Throws<ArgumentException>(Configure); continue; }
            var rp = Configure();
            var ch = row.GetProperty("challenge");
            bool register = row.Text("ceremony") == "registration";
            await challenges.PutAsync("id", new(ch.Text("challenge")!, ch.Text("ceremony") == "registration" ? PasskeyCeremonyKind.Registration : PasskeyCeremonyKind.Authentication, rp.Id, ch.Text("user_id"), DateTimeOffset.UnixEpoch.AddYears(130)), TestContext.Current.CancellationToken);
            if (!register)
            {
                var s = row.GetProperty("stored");
                await store.AddAsync(new(s.Text("credential_id")!, s.Text("user_id")!, s.Text("rp_id")!, [.. System.Buffers.Text.Base64Url.DecodeFromChars(s.Text("public_key")!)], clock.GetUtcNow()) { SignCount = s.GetProperty("sign_count").GetUInt32(), MultiDevice = s.GetProperty("multi_device").GetBoolean() }, 25, TestContext.Current.CancellationToken);
            }
            var response = row.GetProperty("response");
            var result = register ? await service.FinishRegistrationAsync(rp, new("id"), row.Text("user_id")!, response, cancellationToken: TestContext.Current.CancellationToken) : await service.FinishAuthenticationAsync(rp, new("id"), response, cancellationToken: TestContext.Current.CancellationToken);
            Assert.True(expected.GetProperty(register ? "registered" : "valid").GetBoolean() == (result is PasskeyResult.Accepted), row.Text("name"));
            if (result is PasskeyResult.Refused failed) { Assert.Equal(expected.Text("reason"), JsonNamingPolicy.SnakeCaseLower.ConvertName(failed.Reason.ToString())); continue; }
            var success = Assert.IsType<PasskeyResult.Accepted>(result);
            var p = await store.FindAsync(success.Passkey.CredentialId, TestContext.Current.CancellationToken);
            Assert.NotNull(p);
            Assert.Equal(expected.GetProperty("user_verified").GetBoolean(), success.UserVerified);
            Assert.Equal(expected.GetProperty("sign_count").GetUInt32(), p.SignCount);
            Assert.Equal(expected.GetProperty("backed_up").GetBoolean(), p.BackedUp);
            if (!register) { Assert.Equal(expected.Text("user_id"), p.UserId); continue; }
            Assert.Equal(expected.Text("credential_id"), p.CredentialId);
            Assert.Equal(expected.Text("public_key"), System.Buffers.Text.Base64Url.EncodeToString(p.PublicKey.AsSpan()));
            Assert.Equal(expected.GetProperty("multi_device").GetBoolean(), p.MultiDevice);
            Assert.Equal(expected.GetProperty("transports").EnumerateArray().Select(t => t.GetString()), p.Transports);
        }
    }
    private sealed class FailingLimiter : IRateLimiter
    {
        public Task<RateLimitResult> CheckAsync(string key, CancellationToken cancellationToken = default) => throw new IOException();
        public Task ResetAsync(string key, CancellationToken cancellationToken = default) => throw new IOException();
    }
    [Fact]
    public async Task HookAndConfigurationErrors()
    {
        var ct = TestContext.Current.CancellationToken;
        var rp = new PasskeyRelyingParty("example.com", "Test", ["https://example.com"]);
        var options = new PasskeyServiceOptions { Store = new MemoryPasskeyStore(), Challenges = new MemoryPasskeyChallengeStore(), RateLimiter = new FailingLimiter(), OnEventAsync = (_, _) => throw new IOException(), Logger = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance };
        Assert.Throws<ArgumentException>(() => new PasskeyService(options with { Algorithms = [] }));
        Assert.Throws<ArgumentException>(() => new PasskeyService(options with { Algorithms = [PasskeyAlgorithm.ES256, PasskeyAlgorithm.ES256] }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new PasskeyService(options with { ChallengeLifetime = TimeSpan.FromTicks(1) }));
        if (!System.Security.Cryptography.MLDsa.IsSupported) Assert.Throws<PlatformNotSupportedException>(() => new PasskeyService(options with { Algorithms = [PasskeyAlgorithm.MLDsa44] }));
        var strict = new PasskeyService(options);
        await Assert.ThrowsAsync<IdentityException>(() => strict.StartAuthenticationAsync(rp, rateLimitKey: "a", cancellationToken: ct));
        var observer = new PasskeyService(options with { LogOnly = true });
        var pending = await observer.StartAuthenticationAsync(rp, cancellationToken: ct);
        Assert.DoesNotContain(pending.CeremonyId.Expose(), pending.ToString(), StringComparison.Ordinal);
        Assert.IsType<PasskeyResult.Refused>(await observer.FinishAuthenticationAsync(rp, pending.CeremonyId, default, rateLimitKey: "browser", cancellationToken: ct));
        var limited = new PasskeyService(options with { RateLimiter = new DefaultRateLimiter(new MemoryRateLimitStore(), TimeProvider.System, 1) });
        await limited.StartAuthenticationAsync(rp, rateLimitKey: "a", cancellationToken: ct);
        await Assert.ThrowsAsync<IdentityException>(() => limited.StartAuthenticationAsync(rp, rateLimitKey: "a", cancellationToken: ct));
        await limited.StartAuthenticationAsync(rp, rateLimitKey: "b", cancellationToken: ct);
        await limited.StartAuthenticationAsync(rp, cancellationToken: ct);
        await limited.StartAuthenticationAsync(rp, cancellationToken: ct);
    }
}
