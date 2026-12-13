using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class TokenConfiguration
{
    private sealed record Client(string Id) : IClient;
    private sealed record User(string Id, string Username) : IUser;

    [Fact]
    public async Task ClockAndDurationsAreIndependentOfTheFamilyAnchor()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var duration = TimeSpan.FromHours(2);
        var policy = new DefaultTokenPolicy<Client, User>(clock, duration, duration, duration);
        var client = new Client("web");
        var user = new User("sub", "lee");
        clock.Advance(TimeSpan.FromMinutes(1));
        var scope = Scope.Parse("read");
        Assert.Same(scope, new ScopeDecision.Grant(scope).Scope);
        Assert.Throws<ArgumentNullException>(() => new ScopeDecision.Grant(null!));
        Assert.NotEqual<ScopeDecision>(new ScopeDecision.Reject(), await policy.AcceptedScopeAsync(client, user, scope, TestContext.Current.CancellationToken));
        Assert.Equal(clock.GetUtcNow() + duration, await policy.AccessTokenExpiresAtAsync(client, null, null, TestContext.Current.CancellationToken));
        Assert.Equal(clock.GetUtcNow() + duration, await policy.RefreshTokenExpiresAtAsync(client, user, null, TestContext.Current.CancellationToken));
        Assert.Equal(DateTimeOffset.UnixEpoch + duration, await policy.RefreshTokenFamilyExpiresAtAsync(client, user, DateTimeOffset.UnixEpoch, null, TestContext.Current.CancellationToken));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DefaultTokenPolicy<Client, User>(accessLifetime: TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DefaultTokenPolicy<Client, User>(refreshLifetime: TimeSpan.FromTicks(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DefaultTokenPolicy<Client, User>(familyLifetime: duration));
    }

    [Fact]
    public async Task GeneratorHonorsCancellationAndTypedInputs()
    {
        var client = new Client("web");
        var user = new User("sub", "lee");
        var scope = Scope.Parse("read");
        var generator = new OpaqueTokenGenerator<Client, User>();
        var access = new AccessTokenRequest<Client, User>(client, user) { Scope = scope, AuthenticationContext = null, Resource = "https://example.org", ExpiresAt = DateTimeOffset.UnixEpoch, Extensions = new(Confirmation: new("key")) };
        var refresh = new RefreshTokenRequest<Client, User>(client, user, scope);
        Assert.Same(refresh.Client, access.Client);
        Assert.Same(refresh.User, access.User);
        Assert.Same(refresh.Scope, access.Scope);
        Assert.Null(access.AuthenticationContext);
        Assert.NotNull(access.Resource);
        Assert.NotNull(access.ExpiresAt);
        Assert.Null(access.Extensions.Actor);
        Assert.Equal("key", access.Extensions.Confirmation!.Jkt);
        Assert.Throws<ArgumentNullException>(() => new AccessTokenRequest<Client, User>(client, null) { Extensions = null! });
        Assert.Throws<ArgumentException>(() => new TokenConfirmation(""));
        Assert.Throws<ArgumentNullException>(() => new RefreshTokenRequest<Client, User>(client, null!));
        await Assert.ThrowsAsync<OperationCanceledException>(() => generator.GenerateAccessTokenAsync(access, new(true)));
        await Assert.ThrowsAsync<OperationCanceledException>(() => generator.GenerateRefreshTokenAsync(refresh, new(true)));
        Assert.Equal(32, System.Buffers.Text.Base64Url.DecodeFromChars((await generator.GenerateAccessTokenAsync(access, TestContext.Current.CancellationToken)).Expose()).Length);
        Assert.Equal(32, System.Buffers.Text.Base64Url.DecodeFromChars((await generator.GenerateRefreshTokenAsync(refresh, TestContext.Current.CancellationToken)).Expose()).Length);
    }
}
