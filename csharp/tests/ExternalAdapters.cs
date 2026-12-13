using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ExternalAdapters
{
    [Fact]
    public async Task StoredTransientRequiresExplicitExportAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var ct = TestContext.Current.CancellationToken;
        var provider = new OAuth2Provider(new()
        {
            Id = "example",
            DisplayName = "Example",
            DefaultScopes = Scope.Parse("profile"),
            AuthorizationEndpoint = "https://issuer.example/authorize",
            TokenEndpoint = "https://issuer.example/token",
            ClientId = "app",
            ClientSecret = new("test-credential"),
            UsesPkce = true,
            MapProfile = (_, _) => throw new InvalidOperationException()
        });
        Assert.Equal("Example", provider.DisplayName);
        var flow = new ExternalAuthFlow(provider, clock);
        var start = await flow.StartAsync("https://app.example/callback", cancellationToken: ct);
        var stored = start.Transient.ToStored();
        var verifier = start.Transient.CodeVerifier!.Expose();
        Assert.DoesNotContain(verifier, stored.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(verifier, start.ToString(), StringComparison.Ordinal);
        Assert.Equal(verifier, stored.ToJson()["codeVerifier"]!.GetValue<string>());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ExternalAuthException("example", (ExternalAuthErrorCode)99));
        var profile = new ExternalProfile { Subject = "sensitive", Provider = "example" };
        var mapped = new OAuth2ProfileMapping { Subject = profile.Subject };
        Assert.DoesNotContain(profile.Subject, profile.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(profile.Subject, mapped.ToString(), StringComparison.Ordinal);
        await Assert.ThrowsAsync<ExternalAuthException>(() => provider.FetchProfileAsync(start.Transient with { CodeVerifier = null }, new Secret("code"), cancellationToken: ct));
    }
}
