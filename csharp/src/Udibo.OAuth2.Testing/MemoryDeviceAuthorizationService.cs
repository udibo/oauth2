using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2.Testing;

/// <summary>Process-local device authorization fixture with atomic decisions and claims across handles.</summary>
/// <example><code>
/// static MemoryDeviceAuthorizationService&lt;IClient, IUser&gt; Devices(MemoryAuthorizationServer&lt;IClient, IUser&gt; issuer) =&gt;
///     issuer.Devices;
/// </code></example>
public sealed class MemoryDeviceAuthorizationService<TClient, TUser> : IDeviceAuthorizationService<TClient, TUser>
    where TClient : class, IClient where TUser : class, IUser
{
    private sealed record Stored(object Generation, string DeviceHash, string UserHash, string ClientId, DateTimeOffset ExpiresAt,
        Scope? Scope, TimeSpan Interval, DateTimeOffset? LastPolled, string? UserId, bool Denied);
    private sealed class State
    {
        internal readonly Lock Gate = new();
        internal readonly Dictionary<string, Stored> Devices = new(StringComparer.Ordinal);
        internal readonly Dictionary<string, Stored> Users = new(StringComparer.Ordinal);
        internal void Put(Stored entry) => Devices[entry.DeviceHash] = Users[entry.UserHash] = entry;
        internal Stored? Find(string hash, bool user) => (user ? Users : Devices).GetValueOrDefault(hash);
    }

    private readonly State state = new();
    private readonly IClientService<TClient, TUser> clients;
    private readonly IUserService<TUser> users;
    private readonly TimeProvider clock;
    /// <inheritdoc/>
    public TimeSpan Lifetime { get; }
    private static readonly Secret Empty = new("");
    private static readonly UTF8Encoding Strict = new(false, true);

    /// <summary>Creates an empty store with a 30-minute lifetime and five-second polling interval by default.</summary>
    public MemoryDeviceAuthorizationService(IClientService<TClient, TUser> clients, IUserService<TUser> users,
        TimeProvider? clock = null, TimeSpan? lifetime = null, TimeSpan? interval = null)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(users);
        this.clients = clients;
        this.users = users;
        this.clock = clock ?? TimeProvider.System;
        Lifetime = lifetime ?? TimeSpan.FromSeconds(ProtocolDefaults.DeviceCodeLifetime);
        Interval = interval ?? TimeSpan.FromSeconds(ProtocolDefaults.DeviceCodeInterval);
        if (Lifetime < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(lifetime));
        if (Interval < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(interval));
    }

    private MemoryDeviceAuthorizationService(MemoryDeviceAuthorizationService<TClient, TUser> other)
        : this(other.clients, other.users, other.clock, other.Lifetime, other.Interval) => state = other.state;

    /// <summary>Opens a new handle sharing both indexes and all state transitions.</summary>
    public MemoryDeviceAuthorizationService<TClient, TUser> OpenHandle() => new(this);

    /// <inheritdoc/>
    public TimeSpan Interval { get; }

    /// <inheritdoc/>
    public Task<Secret> GenerateDeviceCodeAsync(TClient client, Scope? scope = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(new Secret(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32))));
    }

    /// <inheritdoc/>
    public Task<Secret> GenerateUserCodeAsync(TClient client, Scope? scope = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var code = RandomNumberGenerator.GetString("BCDFGHJKLMNPQRSTVWXYZ23456789", 8);
        return Task.FromResult(new Secret(code.Insert(4, "-")));
    }

    /// <inheritdoc/>
    public Task<DateTimeOffset> ExpiresAtAsync(TClient client, Scope? scope = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(clock.GetUtcNow() + Lifetime);
    }

    private static string Digest(string code)
    {
        var input = Strict.GetBytes(code);
        try { return Convert.ToHexString(SHA256.HashData(input)); }
        finally { CryptographicOperations.ZeroMemory(input); }
    }

    /// <inheritdoc/>
    public Task<DeviceAuthorization<TClient, TUser>> SaveAsync(DeviceAuthorization<TClient, TUser> authorization, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        cancellationToken.ThrowIfCancellationRequested();
        if (authorization.DeviceCode.Expose().Length == 0 || authorization.UserCode.Expose().Length == 0 ||
            authorization.Authorized && authorization.Denied) throw new ArgumentException("Invalid initial state.", nameof(authorization));
        _ = Subjects.Resolve(authorization.Client, authorization.User);
        var entry = new Stored(new object(), Digest(authorization.DeviceCode.Expose()), Digest(authorization.UserCode.Expose()),
            authorization.Client.Id, authorization.ExpiresAt, authorization.Scope, authorization.Interval,
            authorization.LastPolled, authorization.User?.Id, authorization.Denied);
        lock (state.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (state.Devices.ContainsKey(entry.DeviceHash) || state.Users.ContainsKey(entry.UserHash))
                throw new InvalidOperationException("Device authorization already registered.");
            state.Put(entry);
        }
        return Task.FromResult(authorization);
    }

    /// <inheritdoc/>
    public Task<DeviceAuthorization<TClient, TUser>?> GetByDeviceCodeAsync(string code, CancellationToken cancellationToken = default) =>
        ReadAsync(code, false, cancellationToken);
    /// <inheritdoc/>
    public Task<DeviceAuthorization<TClient, TUser>?> GetByUserCodeAsync(string code, CancellationToken cancellationToken = default) =>
        ReadAsync(code, true, cancellationToken);

    private async Task<DeviceAuthorization<TClient, TUser>?> ReadAsync(string code, bool byUser, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrEmpty(code) || code == Secret.Placeholder) return null;
        string hash = Digest(code);
        Stored? entry;
        lock (state.Gate) entry = state.Find(hash, byUser);
        return entry == null ? null : await MaterializeAsync(entry, new Secret(code), byUser, cancellationToken).ConfigureAwait(false);
    }

    private async Task<DeviceAuthorization<TClient, TUser>?> MaterializeAsync(Stored entry, Secret code, bool byUser, CancellationToken cancellationToken)
    {
        var client = await clients.GetAsync(entry.ClientId, cancellationToken).ConfigureAwait(false);
        if (client == null || client.Id != entry.ClientId) return null;
        var user = entry.UserId == null ? null : await users.GetAsync(entry.UserId, cancellationToken).ConfigureAwait(false);
        if (user?.Id != entry.UserId) return null;
        _ = Subjects.Resolve(client, user);
        return Snapshot(entry, code, byUser, client, user);
    }

    private static DeviceAuthorization<TClient, TUser> Snapshot(Stored entry, Secret code, bool byUser, TClient client, TUser? user) =>
        new(byUser ? Empty : code, byUser ? code : Empty, entry.ExpiresAt, client, entry.Interval)
        {
            User = user,
            Denied = entry.Denied,
            Scope = entry.Scope,
            LastPolled = entry.LastPolled
        };

    /// <inheritdoc/>
    public Task<DeviceAuthorization<TClient, TUser>> ApproveAsync(DeviceAuthorizationKey key, TUser user, Scope? scope = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        string id = user.Id;
        ArgumentException.ThrowIfNullOrEmpty(id, nameof(user));
        _ = Strict.GetByteCount(id);
        return ChangeAsync(key, id, scope, null, cancellationToken);
    }

    /// <inheritdoc/>
    public Task<DeviceAuthorization<TClient, TUser>> DenyAsync(DeviceAuthorizationKey key, CancellationToken cancellationToken = default) =>
        ChangeAsync(key, null, null, null, cancellationToken);

    /// <inheritdoc/>
    public Task<DeviceAuthorization<TClient, TUser>> UpdateLastPolledAsync(DeviceAuthorizationKey key, TimeSpan interval, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(interval, TimeSpan.Zero);
        return ChangeAsync(key, null, null, interval, cancellationToken);
    }

    private async Task<DeviceAuthorization<TClient, TUser>> ChangeAsync(DeviceAuthorizationKey key, string? userId, Scope? scope, TimeSpan? interval, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(key);
        string hash = Digest(key.Code.Expose());
        object? generation = null;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Stored current;
            lock (state.Gate) current = state.Find(hash, key.IsUserCode) ?? throw new InvalidOperationException("Authorization missing.");
            generation ??= current.Generation;
            if (!ReferenceEquals(generation, current.Generation)) throw new InvalidOperationException("Authorization replaced.");
            if (interval == null && (current.UserId != null || current.Denied || userId == current.ClientId))
                throw new InvalidOperationException("Decision refused.");
            var next = interval != null ? current with { Interval = interval.Value }
                : current with { UserId = userId, Denied = userId == null, Scope = scope ?? current.Scope };
            var result = await MaterializeAsync(next, key.Code, key.IsUserCode, cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException("Registration missing.");
            lock (state.Gate)
            {
                if (interval != null)
                {
                    next = next with { LastPolled = clock.GetUtcNow() };
                    result = Snapshot(next, key.Code, key.IsUserCode, result.Client, result.User);
                }
                else if (Expiry.IsExpired(clock, current.ExpiresAt)) throw new InvalidOperationException("Authorization expired.");
                cancellationToken.ThrowIfCancellationRequested();
                if (!ReferenceEquals(current, state.Find(hash, key.IsUserCode))) continue;
                state.Put(next);
                return result;
            }
        }
    }

    internal bool Claim(string deviceCode, Action prepare, CancellationToken cancellationToken) => Remove(Digest(deviceCode), false, cancellationToken, prepare);

    /// <inheritdoc/>
    public Task<bool> RevokeAsync(DeviceAuthorizationKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Task.FromResult(Remove(Digest(key.Code.Expose()), key.IsUserCode, cancellationToken));
    }

    private bool Remove(string hash, bool user, CancellationToken cancellationToken, Action? prepare = null)
    {
        lock (state.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var entry = state.Find(hash, user);
            if (entry == null) return false;
            prepare?.Invoke();
            cancellationToken.ThrowIfCancellationRequested();
            state.Devices.Remove(entry.DeviceHash);
            state.Users.Remove(entry.UserHash);
            return true;
        }
    }
}
