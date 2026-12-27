using Xunit;
namespace Udibo.OAuth2.Tests;

public sealed class SessionLeases
{
    private sealed class ControlledClock : TimeProvider
    {
        public long Milliseconds { get; set; }
        public override long GetTimestamp() => Milliseconds;
        public override long TimestampFrequency => 1000;
        public Action? Tick { get; private set; }
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Tick = () => callback(state);
            return new Timer(callback, state, Timeout.Infinite, Timeout.Infinite);
        }
    }
    [Fact]
    public async Task TimerFencingAndWaiterCancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ControlledClock();
        var store = new MemorySessionStore(clock, TimeSpan.FromSeconds(1));
        var data = new SessionData(new(new("access"), TokenScheme.Bearer), DateTimeOffset.UnixEpoch) { Subject = "op-user", Sid = new("op-session") };
        var id = await store.CreateAsync(data, ct);
        await store.WithRefreshLockAsync(id, async (lease, token) =>
        {
            var renew = clock.Tick!;
            clock.Milliseconds = 800;
            renew();
            clock.Milliseconds = 1100;
            await lease.UpdateAsync(data, token).ConfigureAwait(true);
            using var source = new CancellationTokenSource();
            var blocked = store.WithRefreshLockAsync(id, (_, _) => Task.FromResult(1), source.Token);
            await source.CancelAsync().ConfigureAwait(true);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => blocked).ConfigureAwait(true);
            clock.Milliseconds = 2000;
            renew();
            clock.Milliseconds = 1000;
            await Assert.ThrowsAsync<OAuth2Exception>(() => lease.UpdateAsync(data, token)).ConfigureAwait(true);
            return true;
        }, ct);
        Assert.Equal(0, await store.DestroyByLogoutAsync(new("op-user", "other"), ct));
        Assert.Equal(1, await store.DestroyByLogoutAsync(new("op-user"), ct));
        Assert.Throws<ArgumentException>(() => new LogoutCriteria());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemorySessionStore(clock, TimeSpan.Zero));
    }
}
