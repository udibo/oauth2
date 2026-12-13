using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Xunit;
namespace Udibo.OAuth2.Tests;

public sealed class SoftwareAuthenticator
{
    [Fact]
    public async Task PlatformSignaturesAndLifetime()
    {
        const string origin = "https://example.com";
        const string top = "https://www.example.net";
        var ct = TestContext.Current.CancellationToken;
        var rp = new PasskeyRelyingParty("example.com", "Example", [origin], [top]);
        foreach (var algorithm in Enum.GetValues<PasskeyAlgorithm>())
        {
            var config = new TestPasskeyAuthenticatorOptions { Origin = origin, Algorithms = [algorithm], CountSignatures = true };
            if (!MLDsa.IsSupported && algorithm is PasskeyAlgorithm.MLDsa44 or PasskeyAlgorithm.MLDsa65 or PasskeyAlgorithm.MLDsa87)
            {
                Assert.Throws<PlatformNotSupportedException>(() => new TestPasskeyAuthenticator(config));
                continue;
            }
            var service = new PasskeyService(new() { Store = new MemoryPasskeyStore(), Challenges = new MemoryPasskeyChallengeStore(), Algorithms = [algorithm] });
            var registration = await service.StartRegistrationAsync(rp, new("subject", "account"), ct);
            var device = new TestPasskeyAuthenticator(config);
            using (device)
            {
                var response = await device.RegisterAsync(registration.Options, new() { TopOrigin = top }, ct);
                var saved = Assert.IsType<PasskeyResult.Accepted>(await service.FinishRegistrationAsync(rp, registration.CeremonyId, "subject", response, cancellationToken: ct));
                Assert.Equal(saved.Passkey.CredentialId, Assert.Single(device.Credentials).CredentialId);
                var assertion = await service.StartAuthenticationAsync(rp, "subject", cancellationToken: ct);
                using var canceled = new CancellationTokenSource();
                await canceled.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => device.AuthenticateAsync(assertion.Options, cancellationToken: canceled.Token));
                Assert.Equal(1u, device.Credentials[0].SignCount);
                var proof = await device.AuthenticateAsync(assertion.Options, new() { TopOrigin = top }, ct);
                var used = Assert.IsType<PasskeyResult.Accepted>(await service.FinishAuthenticationAsync(rp, assertion.CeremonyId, proof, "subject", cancellationToken: ct));
                Assert.Equal(2u, used.Passkey.SignCount);
                await Assert.ThrowsAsync<InvalidOperationException>(() => device.AuthenticateAsync(assertion.Options, new() { CredentialId = "absent" }, ct));
            }
            Assert.Throws<ObjectDisposedException>(() => device.Credentials);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => device.RegisterAsync(registration.Options, cancellationToken: ct));
        }
        using var empty = new TestPasskeyAuthenticator(new() { Origin = origin });
        await Assert.ThrowsAsync<ArgumentException>(() => empty.RegisterAsync(new JsonObject(), cancellationToken: ct));
        var unsupported = new PasskeyService(new() { Store = new MemoryPasskeyStore(), Challenges = new MemoryPasskeyChallengeStore(), Algorithms = [PasskeyAlgorithm.EdDSA] });
        var creation = await unsupported.StartRegistrationAsync(rp, new("account", "name"), ct);
        await Assert.ThrowsAsync<InvalidOperationException>(() => empty.RegisterAsync(creation.Options, cancellationToken: ct));
    }
}
