using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class DeviceCases
{
    private sealed record App(string Id) : IClient;
    private sealed record Person(string Id) : IUser;
    private sealed class PausedUsers : IUserService<Person>
    {
        public TaskCompletionSource<Person?> Found { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<Person?> GetAsync(string id, CancellationToken cancellationToken = default) => Found.Task.WaitAsync(cancellationToken);
        public Task<Person?> GetAuthenticatedAsync(string username, string password, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }

    [Fact]
    public async Task CannotDecideReplacementAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var users = new PausedUsers();
        var clients = new MemoryClientService<App, Person>(users);
        var app = new App("device");
        clients.Register(app);
        var user = new Person("user");
        var store = new MemoryDeviceAuthorizationService<App, Person>(clients, users, clock);
        var device = await store.GenerateDeviceCodeAsync(app, cancellationToken: ct);
        var code = await store.GenerateUserCodeAsync(app, cancellationToken: ct);
        var expires = await store.ExpiresAtAsync(app, cancellationToken: ct);
        var original = new DeviceAuthorization<App, Person>(device, code, expires, app, store.Interval);
        await store.SaveAsync(original, ct);
        var handle = store.OpenHandle();
        var view = await handle.GetByUserCodeAsync(code.Expose(), ct);
        Assert.NotNull(view);
        Assert.Empty(view.DeviceCode.Expose());
        var key = DeviceAuthorizationKey.From(view);
        var pending = handle.ApproveAsync(key, user, cancellationToken: ct);
        Assert.False(pending.IsCompleted);
        Assert.True(await store.RevokeAsync(DeviceAuthorizationKey.From(original), ct));
        var replacement = new DeviceAuthorization<App, Person>(new("replacement"), code, expires, app, store.Interval);
        await store.SaveAsync(replacement, ct);
        users.Found.SetResult(user);
        await Assert.ThrowsAsync<InvalidOperationException>(() => pending);
        var updated = await handle.UpdateLastPolledAsync(key, TimeSpan.FromSeconds(8), ct);
        Assert.Equal(clock.GetUtcNow(), updated.LastPolled);
        var current = await handle.GetByDeviceCodeAsync("replacement", ct);
        Assert.NotNull(current);
        Assert.Empty(current.UserCode.Expose());
        Assert.False(current.Authorized);
        Assert.False(current.Denied);
        Assert.Equal(updated.LastPolled, current.LastPolled);
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.SaveAsync(original, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => store.SaveAsync(view, ct));
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.DenyAsync(key, cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.UpdateLastPolledAsync(key, TimeSpan.FromSeconds(3), cancelled.Token));
        Assert.Throws<ArgumentException>(() => DeviceAuthorizationKey.ByDeviceCode(new("")));
        Assert.Throws<ArgumentException>(() => new DeviceAuthorization<App, Person>(new(""), new(""), expires, app, store.Interval));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemoryDeviceAuthorizationService<App, Person>(clients, users, clock, TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemoryDeviceAuthorizationService<App, Person>(clients, users, clock, interval: TimeSpan.FromSeconds(-1)));
    }
}
