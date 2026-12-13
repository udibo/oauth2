using System.Text.Json.Nodes;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class LinkAdapter
{
    [Fact]
    public async Task JsonSnapshotsAndConcurrentClaims()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var store = new MemoryTokenFlowStore();
        var service = new TokenFlowService(store, clock);
        var purpose = TokenPurpose.EmailVerification;
        var payload = new JsonObject { ["nested"] = new JsonObject { ["field"] = "first" } };
        var stale = await service.CreateAsync(purpose, "user", TimeSpan.FromMinutes(1), payload, cancellationToken: ct);
        var link = await service.CreateAsync(purpose, "user", TimeSpan.FromMinutes(1), payload, true, ct);
        payload["nested"]!["field"] = "caller changed data";
        Assert.Null(await service.ValidateAsync(purpose, stale.Token, ct));
        var copy = await service.ValidateAsync(purpose, link.Token, ct);
        Assert.NotNull(copy);
        Assert.Equal("first", (string?)copy.Data!["nested"]!["field"]);
        copy.Data.Clear();
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = Enumerable.Range(0, 8).Select(async _ => { await start.Task.ConfigureAwait(true); return await service.ConsumeAsync(purpose, link.Token, ct).ConfigureAwait(true); }).ToArray();
        start.SetResult();
        var winner = Assert.Single((await Task.WhenAll(tasks)).OfType<TokenStatus.Valid>());
        Assert.Equal("first", (string?)winner.Data!["nested"]!["field"]);
        await service.InvalidateAsync(purpose, winner.Subject, ct);
        clock.Set(link.ExpiresAt);
        Assert.IsType<TokenStatus.Consumed>(await service.InspectAsync(purpose, link.Token, ct));
        var expired = await service.CreateAsync(TokenPurpose.SignIn, "user", TimeSpan.Zero, cancellationToken: ct);
        Assert.IsType<TokenStatus.Expired>(await service.InspectAsync(TokenPurpose.SignIn, expired.Token, ct));
        Assert.NotEqual(TokenPurpose.AccountUnlock.ToString(), TokenPurpose.PasswordReset.ToString());
    }
}
