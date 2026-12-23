using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

// Verify native ECDSA interoperability with independently generated, valid
// registrations and assertions. Shared vectors supply the refusal cases.
public sealed class PasskeyPlatform
{
    [Fact]
    public async Task RelatedOriginIsAcceptedOnlyWhenListedAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        const string related = "https://login.shop.example";
        Assert.Throws<ArgumentException>(() => new PasskeyRelyingParty("app.example", "App", [related]));
        Assert.Throws<ArgumentException>(() => new PasskeyRelyingParty("app.example", "App", ["https://app.example"]) { RelatedOrigins = ["http://shop.example"] });
        Assert.Throws<ArgumentException>(() => new PasskeyRelyingParty("app.example", "App", ["https://app.example"]) { RelatedOrigins = ["https://shop.example/"] });
        Assert.Equal(["http://tenant.app.localhost:3000"], new PasskeyRelyingParty("app.example", "App", ["https://app.example"]) { RelatedOrigins = ["http://tenant.app.localhost:3000"] }.RelatedOrigins);
        var service = new PasskeyService(new() { Store = new MemoryPasskeyStore(), Challenges = new MemoryPasskeyChallengeStore() });
        using var device = new TestPasskeyAuthenticator(new() { Origin = related });
        var plain = new PasskeyRelyingParty("app.example", "App", ["https://app.example"]);
        var refused = await service.StartRegistrationAsync(plain, new("person", "name"), ct);
        Assert.IsType<PasskeyResult.Refused>(await service.FinishRegistrationAsync(plain, refused.CeremonyId, "person", await device.RegisterAsync(refused.Options, cancellationToken: ct), cancellationToken: ct));
        var rp = new PasskeyRelyingParty("app.example", "App", ["https://app.example"]) { RelatedOrigins = [related] };
        var options = await service.StartRegistrationAsync(rp, new("person", "name"), ct);
        Assert.IsType<PasskeyResult.Accepted>(await service.FinishRegistrationAsync(rp, options.CeremonyId, "person", await device.RegisterAsync(options.Options, cancellationToken: ct), cancellationToken: ct));
    }

    [Fact]
    public async Task GeneratedCredentialsRoundTripAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        const string origin = "https://app.example";
        var rp = new PasskeyRelyingParty("app.example", "App", [origin]);
        int rounds = Environment.GetEnvironmentVariable("UDIBO_PASSKEY_NIGHTLY") == "1" ? 512 : 4;
        for (int i = 0; i < rounds; i++)
        {
            var service = new PasskeyService(new()
            {
                Store = new MemoryPasskeyStore(),
                Challenges = new MemoryPasskeyChallengeStore(),
                Algorithms = [PasskeyAlgorithm.ES256]
            });
            using var device = new TestPasskeyAuthenticator(new()
            {
                Origin = origin,
                Synced = (i & 1) != 0,
                CountSignatures = (i & 2) != 0
            });
            var options = await service.StartRegistrationAsync(rp, new("person", "name"), ct);
            var created = await device.RegisterAsync(options.Options, cancellationToken: ct);
            var envelope = PasskeyCbor.Map(Field(created, "attestationObject"), minimal: false);
            var data = AuthenticatorData.Parse(Assert.IsType<byte[]>(envelope["authData"]));
            var credential = Assert.IsType<AttestedCredential>(data.Credential);
            var cose = PasskeyCbor.Map(credential.PublicKey, minimal: true);
            var registered = await service.FinishRegistrationAsync(rp, options.CeremonyId, "person", created, cancellationToken: ct);
            var saved = Assert.IsType<PasskeyResult.Accepted>(registered).Passkey;
            Assert.Equal(credential.PublicKey, saved.PublicKey.ToArray());

            using var native = ECDsa.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint
                {
                    X = Assert.IsType<byte[]>(cose[(Int128)(-2)]),
                    Y = Assert.IsType<byte[]>(cose[(Int128)(-3)])
                }
            });
            var start = await service.StartAuthenticationAsync(rp, "person", cancellationToken: ct);
            var proof = await device.AuthenticateAsync(start.Options, cancellationToken: ct);
            byte[] signed = [.. Field(proof, "authenticatorData"), .. SHA256.HashData(Field(proof, "clientDataJSON"))];
            Assert.True(native.VerifyData(signed, Field(proof, "signature"), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            var authenticated = await service.FinishAuthenticationAsync(rp, start.CeremonyId, proof, "person", cancellationToken: ct);
            Assert.Equal(saved.CredentialId, Assert.IsType<PasskeyResult.Accepted>(authenticated).Passkey.CredentialId);
        }
    }

    private static byte[] Field(JsonElement reply, string name) =>
        Base64Url.DecodeFromChars(reply.GetProperty("response").GetProperty(name).GetString());
}
