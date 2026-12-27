using Udibo.OAuth2.Identity;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class CryptoVectors
{
    private static JsonElement Load(string name) =>
        JsonElement.Parse(Replay.Load("vectors", name));

    [Fact]
    public void SealedValues()
    {
        var data = Load("seal.json");
        using var key = SealKey.Derive(new Secret(data.GetProperty("secret").GetString()!), data.GetProperty("info").GetString()!);
        var envelopes = new List<string>();
        var cases = data.GetProperty("open").EnumerateArray();
        Assert.NotEmpty(cases);
        foreach (var row in cases)
        {
            var opened = key.Unseal(row.GetProperty("sealed").GetString()!);
            if (row.GetProperty("plaintext").GetString() is { } text)
            {
                Assert.Equal(Encoding.UTF8.GetBytes(text), opened);
                var sealedValue = key.Seal(opened);
                envelopes.Add(sealedValue.Expose());
                Assert.Equal(opened, key.Unseal(sealedValue.Expose()));
            }
            else Assert.Null(opened);
        }
        File.WriteAllLines(Path.Combine(AppContext.BaseDirectory, "sealed.txt"), envelopes);
    }

    [Fact]
    public void Thumbprints()
    {
        var cases = Load("jwk-thumbprint.json").GetProperty("cases").EnumerateArray();
        Assert.NotEmpty(cases);
        foreach (var row in cases)
        {
            var key = row.GetProperty("jwk");
            if (row.TryGetProperty("error", out _)) Assert.Throws<FormatException>(() => Jwk.Thumbprint(key));
            else Assert.Equal(row.GetProperty("thumbprint").GetString(), Jwk.Thumbprint(key));
        }
    }

    [Fact]
    public async Task NativePasswordVectors()
    {
        var ct = TestContext.Current.CancellationToken;
        var reader = PasswordIdentityService.Mixed();
        var rows = Load("password-credentials.json").GetProperty("cases").EnumerateArray();
        Assert.NotEmpty(rows);
        foreach (var row in rows)
        {
            var stored = row.GetProperty("credential");
            var settings = stored.GetProperty("params");
            var credential = new PasswordCredential
            {
                Hash = new Secret(stored.GetProperty("hash").GetString()!),
                Salt = stored.GetProperty("salt").GetString()!,
                Parameters = new(settings.GetProperty("algorithm").GetString()!, settings.GetProperty("iterations").GetInt32())
                {
                    Settings = settings.TryGetProperty("settings", out var value) ? value.GetString() : null
                }
            };
            Assert.True(await reader.VerifyAsync(new Secret(row.GetProperty("password").GetString()!), credential, ct));
        }
    }

    [Fact]
    public async Task PasswordFormats()
    {
        var ct = TestContext.Current.CancellationToken;
        var password = new Secret("example owl");
        var reader = PasswordIdentityService.Mixed();
        var forward = PasswordIdentityService.Mixed(writeArgon2id: true);
        var reverse = PasswordIdentityService.Mixed(migrateFromArgon2id: true);
        var original = await reader.HashAsync(password, ct);
        Assert.True(await forward.VerifyAsync(password, original, ct));
        Assert.True(forward.NeedsRehash(original));
        var argon = await forward.HashAsync(password, ct);
        Assert.False(await reader.VerifyAsync(new Secret("wrong"), argon, ct));
        Assert.True(await reader.VerifyAsync(password, argon, ct));
        Assert.False(reader.NeedsRehash(argon));
        Assert.False(forward.NeedsRehash(argon));
        Assert.True(reverse.NeedsRehash(argon));
        Assert.True(await new PasswordIdentityService().VerifyAsync(password, await reverse.HashAsync(password, ct), ct));
        Assert.Throws<ArgumentException>(() => PasswordIdentityService.Mixed(true, true));
        Assert.False(await reader.VerifyAsync(password, new PasswordCredential
        {
            Salt = argon.Salt,
            Hash = argon.Hash,
            Parameters = new("argon2id", 2) { Settings = "v=19,m=99999999,p=1" }
        }, ct));
    }

    [Fact]
    public async Task Passwords()
    {
        var ct = TestContext.Current.CancellationToken;
        var service = new PasswordIdentityService();
        Assert.Equal(ProtocolDefaults.Pbkdf2Iterations, service.Iterations);
        var cases = Load("pbkdf2.json").GetProperty("cases").EnumerateArray();
        Assert.NotEmpty(cases);
        foreach (var row in cases)
        {
            var password = new Secret(row.GetProperty("password").GetString()!);
            var hash = PasswordDerivation.Pbkdf2(password, row.GetProperty("salt").GetString()!, row.GetProperty("iterations").GetInt32());
            Assert.Equal(row.GetProperty("hash").GetString(), hash.Expose());
            int iterations = row.GetProperty("iterations").GetInt32();
            var credential = new PasswordCredential { Hash = hash, Salt = row.GetProperty("salt").GetString()!, Parameters = new(PasswordIdentityService.Algorithm, iterations) };
            Assert.Equal(password.Expose().Length > 0, await service.VerifyAsync(password, credential, ct));
            Assert.Equal(iterations < service.Iterations, service.NeedsRehash(credential));
            if (iterations == ProtocolDefaults.Pbkdf2LegacyIterations)
            {
                var old = new PasswordCredential { Hash = hash, Salt = credential.Salt };
                Assert.True(service.NeedsRehash(old));
                Assert.Equal(password.Expose().Length > 0, await service.VerifyAsync(password, old, ct));
            }
        }
    }

    [Fact]
    public async Task PasswordServiceConfiguration()
    {
        var ct = TestContext.Current.CancellationToken;
        var service = new PasswordIdentityService(10);
        var value = new Secret("sample passphrase");
        var stored = await service.HashAsync(value, ct);
        Assert.DoesNotContain(stored.Hash.Expose(), JsonSerializer.Serialize(stored), StringComparison.Ordinal);
        Assert.True(await service.VerifyAsync(value, stored, ct));
        Assert.Equal(PasswordIdentityService.LegacyIterations, ProtocolDefaults.Pbkdf2LegacyIterations);
        Assert.Equal(9, PasswordIdentityService.RemainingIterations(10, 2));
        Assert.Equal(1, PasswordIdentityService.RemainingIterations(10, 10));
        Assert.Equal(0, PasswordIdentityService.RemainingIterations(10, 12));
        Assert.False(await service.VerifyAsync(value, new() { Hash = stored.Hash, Salt = "bad\ud800", Parameters = stored.Parameters }, ct));
        using var stopped = new CancellationTokenSource();
        await stopped.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.HashAsync(value, stopped.Token));
        var policy = new PasswordPolicy { MinLength = 20, MaxLength = 24, Validators = [(_, _) => Task.FromResult<string?>("custom")] };
        Assert.Equal(2, (await policy.CheckAsync(value, ct)).Issues.Length);
        await Assert.ThrowsAsync<IdentityException>(() => policy.AssertAsync(new(new string('a', 25)), ct));
        var broken = new PasswordPolicy { Validators = [(_, _) => throw new IOException()] };
        var failure = await Assert.ThrowsAsync<IdentityException>(() => broken.AssertAsync(value, ct));
        Assert.Equal(IdentityErrorCode.WeakPassword, failure.Code);
        Assert.IsType<IOException>(failure.InnerException);
    }

    [Fact]
    public void InvalidConfiguration()
    {
        Assert.Throws<ArgumentException>(() => SealKey.Derive(new Secret(""), "label"));
        Assert.Throws<FormatException>(() => Jwk.Thumbprint(JsonElement.Parse("[]")));
        Assert.Throws<FormatException>(() => Jwk.Thumbprint(JsonElement.Parse("{\"kty\":\"EC\",\"kty\":\"RSA\"}")));
    }

    [Fact]
    public void Jws()
    {
        var data = Load("jws.json");
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(data.GetProperty("now").GetInt64()));
        var keys = data.GetProperty("keys");
        Assert.NotEmpty(data.GetProperty("sign").EnumerateArray());
        Assert.NotEmpty(data.GetProperty("verify").EnumerateArray());
        foreach (var row in data.GetProperty("sign").EnumerateArray())
        {
            using var key = JwsKey.ImportPrivate(new(keys.GetProperty(row.GetProperty("key").GetString()!).GetRawText()));
            Assert.Equal(row.GetProperty("token").GetString(), key.Sign(row.GetProperty("header"), row.GetProperty("payload")).Expose());
        }
        foreach (var row in data.GetProperty("verify").EnumerateArray())
        {
            using var key = JwsKey.ImportPublic(keys.GetProperty(row.GetProperty("key").GetString()!));
            var token = new Secret(row.GetProperty("token").GetString()!);
            Assert.Equal(row.GetProperty("signature_valid").GetBoolean(), key.Verify(token, clock).HasValue);
            Assert.Equal(row.GetProperty("accepted").GetBoolean(), key.VerifyAccessToken(token,
                data.GetProperty("issuer").GetString()!, data.GetProperty("audience").GetString()!, clock).HasValue);
        }
    }

    [Fact]
    public void KeyConfiguration()
    {
        var keys = Load("jws.json").GetProperty("keys");
        var ec = keys.GetProperty("es256-a");
        var config = JsonNode.Parse(ec.GetRawText())!;
        using var signer = JwsKey.ImportPrivate(new(config.ToJsonString()));
        using var verifier = JwsKey.ImportPublic(ec);
        var header = JsonElement.Parse("""{"alg":"ES256"}""");
        var token = signer.Sign(header, JsonElement.Parse("{}"));
        Assert.NotNull(verifier.Verify(token, TimeProvider.System));
        Assert.Throws<InvalidOperationException>(() => signer.Verify(token, TimeProvider.System));
        Assert.Throws<InvalidOperationException>(() => verifier.Sign(header, header));
        Assert.Throws<ArgumentException>(() => signer.Sign(JsonElement.Parse("{}"), header));
        Assert.Throws<FormatException>(() => signer.Sign(header, JsonElement.Parse("[]")));
        Assert.Throws<ArgumentOutOfRangeException>(() => verifier.Verify(token, TimeProvider.System, TimeSpan.FromSeconds(-1)));
        Assert.Throws<JsonException>(() => signer.Sign(header, JsonElement.Parse("""{"large":9007199254740992}""")));
        foreach (var (name, value) in new[] { ("use", "enc"), ("alg", "RS256"), ("crv", "P-521"), ("key_ops", "sign") })
        {
            var invalid = config.DeepClone();
            invalid[name] = value;
            Assert.Throws<ArgumentException>(() => JwsKey.ImportPublic(JsonElement.Parse(invalid.ToJsonString())));
        }
        var operations = config.DeepClone();
        operations["key_ops"] = new JsonArray("verify", "verify");
        Assert.Throws<ArgumentException>(() => JwsKey.ImportPublic(JsonElement.Parse(operations.ToJsonString())));
        operations["key_ops"] = new JsonArray("sign");
        Assert.Throws<ArgumentException>(() => JwsKey.ImportPublic(JsonElement.Parse(operations.ToJsonString())));
        operations["x"] = "AQ";
        operations.AsObject().Remove("key_ops");
        Assert.Throws<ArgumentException>(() => JwsKey.ImportPublic(JsonElement.Parse(operations.ToJsonString())));
        Assert.Null(verifier.Verify(new Secret("ew.e30.AQ"), TimeProvider.System));
        config["d"] = keys.GetProperty("es256-b").GetProperty("d").GetString();
        Assert.ThrowsAny<CryptographicException>(() => JwsKey.ImportPrivate(new(config.ToJsonString())));
        config["x"] = "!";
        Assert.Throws<FormatException>(() => JwsKey.ImportPublic(JsonElement.Parse(config.ToJsonString())));
        Assert.Throws<ArgumentException>(() => JwsKey.ImportPublic(JsonElement.Parse("""{"kty":"RSA","n":"AQ","e":"Aw"}""")));
    }

    [Fact]
    public void PlatformSupport()
    {
        if (!MLDsa.IsSupported)
        {
            foreach (string name in new[] { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" })
            {
                var unsupported = new JsonObject { ["kty"] = "AKP", ["alg"] = name, ["pub"] = "AQ" };
                Assert.Throws<PlatformNotSupportedException>(() => JwsKey.ImportPublic(JsonElement.Parse(unsupported.ToJsonString())));
            }
            return;
        }
        foreach (var algorithm in new[] { MLDsaAlgorithm.MLDsa44, MLDsaAlgorithm.MLDsa65, MLDsaAlgorithm.MLDsa87 })
        {
            using var original = MLDsa.GenerateKey(algorithm);
            var config = new JsonObject
            {
                ["kty"] = "AKP",
                ["alg"] = algorithm.Name,
                ["pub"] = Base64Url.EncodeToString(original.ExportMLDsaPublicKey()),
                ["priv"] = Base64Url.EncodeToString(original.ExportMLDsaPrivateSeed())
            };
            using var signer = JwsKey.ImportPrivate(new(config.ToJsonString()));
            using var verifier = JwsKey.ImportPublic(JsonElement.Parse(config.ToJsonString()));
            var header = JsonElement.Parse(new JsonObject { ["alg"] = algorithm.Name }.ToJsonString());
            Assert.NotNull(verifier.Verify(signer.Sign(header, JsonElement.Parse("{}")), TimeProvider.System));
            config["pub"] = "AQ";
            Assert.Throws<ArgumentException>(() => JwsKey.ImportPrivate(new(config.ToJsonString())));
        }
    }

    [Fact]
    public void CryptoProviderInteroperability()
    {
        // RFC 8032 section 7.1, test 1.
        byte[] key = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] proof = Convert.FromHexString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        Assert.True(CryptoProvider.VerifyEd25519(key, [], proof));
        Assert.False(CryptoProvider.VerifyEd25519(key, [1], proof));
        Assert.False(CryptoProvider.VerifyEd25519(key, [], proof[1..]));
        Assert.False(CryptoProvider.VerifyEd25519(new byte[32], [], proof));
        // RFC 4231 section 4.2.
        byte[] mac = CryptoProvider.MacSha256(Enumerable.Repeat((byte)0x0b, 20).ToArray(), "Hi There"u8);
        Assert.Equal("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", Convert.ToHexStringLower(mac));
        Assert.Throws<ArgumentException>(() => CryptoProvider.MacSha256([], []));
    }
}
