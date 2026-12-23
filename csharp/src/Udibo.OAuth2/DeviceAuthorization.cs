namespace Udibo.OAuth2;

/// <summary>A single device authorization lookup key with an explicit namespace.</summary>
/// <example><code>
/// static DeviceAuthorizationKey ForUser(Secret code) =&gt; DeviceAuthorizationKey.ByUserCode(code);
/// </code></example>
public sealed class DeviceAuthorizationKey
{
    private DeviceAuthorizationKey(Secret code, bool byUser)
    {
        ArgumentNullException.ThrowIfNull(code);
        if (code.Expose().Length == 0) throw new ArgumentException("Missing device authorization key.", nameof(code));
        Code = code;
        IsUserCode = byUser;
    }
    /// <summary>The presented code.</summary>
    public Secret Code { get; }
    /// <summary>True for a human-entered code. False for a device credential.</summary>
    public bool IsUserCode { get; }
    /// <summary>Uses the device credential namespace.</summary>
    public static DeviceAuthorizationKey ByDeviceCode(Secret code) => new(code, false);
    /// <summary>Uses the human-entered code namespace.</summary>
    public static DeviceAuthorizationKey ByUserCode(Secret code) => new(code, true);
    /// <summary>Uses the returned device credential when available, otherwise the human-entered code.</summary>
    public static DeviceAuthorizationKey From<TClient, TUser>(DeviceAuthorization<TClient, TUser> authorization)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(authorization);
        return authorization.DeviceCode.Expose().Length > 0 ? ByDeviceCode(authorization.DeviceCode) : ByUserCode(authorization.UserCode);
    }
}

/// <summary>Device grant state. A lookup returns only the presented credential and leaves the other one empty.</summary>
/// <example><code>
/// static Task&lt;DeviceAuthorization&lt;IClient, IUser&gt;&gt; PersistAsync(
///     IDeviceAuthorizationService&lt;IClient, IUser&gt; store, DeviceAuthorization&lt;IClient, IUser&gt; device) =&gt; store.SaveAsync(device);
/// </code></example>
public sealed class DeviceAuthorization<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Creates an authorization snapshot with at least one lookup credential.</summary>
    public DeviceAuthorization(Secret deviceCode, Secret userCode, DateTimeOffset expiresAt, TClient client, TimeSpan interval)
    {
        ArgumentNullException.ThrowIfNull(deviceCode);
        ArgumentNullException.ThrowIfNull(userCode);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentOutOfRangeException.ThrowIfLessThan(interval, TimeSpan.Zero);
        if (deviceCode.Expose().Length == 0 && userCode.Expose().Length == 0) throw new ArgumentException("Missing both codes.", nameof(deviceCode));
        DeviceCode = deviceCode;
        UserCode = userCode;
        ExpiresAt = expiresAt;
        Client = client;
        Interval = interval;
    }
    /// <summary>Device credential or an empty secret when reading by user code.</summary>
    public Secret DeviceCode { get; }
    /// <summary>User credential or an empty secret when reading by device code.</summary>
    public Secret UserCode { get; }
    /// <summary>First stale instant.</summary>
    public DateTimeOffset ExpiresAt { get; }
    /// <summary>Device client.</summary>
    public TClient Client { get; }
    /// <summary>Minimum delay between polls.</summary>
    public TimeSpan Interval { get; }
    /// <summary>Requested or approved scope.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Approving resource owner.</summary>
    public TUser? User { get; init; }
    /// <summary>Whether the owner approved this device.</summary>
    public bool Authorized => User != null;
    /// <summary>Whether the owner denied this device.</summary>
    public bool Denied { get; init; }
    /// <summary>Last recorded poll, if any.</summary>
    public DateTimeOffset? LastPolled { get; init; }
}

/// <summary>Device credential service with single-decision and single-consumer semantics across both key namespaces.</summary>
/// <example><code>
/// static Task&lt;DeviceAuthorization&lt;IClient, IUser&gt;&gt; PersistAsync(
///     IDeviceAuthorizationService&lt;IClient, IUser&gt; store, DeviceAuthorization&lt;IClient, IUser&gt; device) =&gt; store.SaveAsync(device);
/// </code></example>
public interface IDeviceAuthorizationService<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Lifetime for a newly issued device authorization.</summary>
    TimeSpan Lifetime { get; }
    /// <summary>Initial polling delay.</summary>
    TimeSpan Interval { get; }
    /// <summary>Generates an unpredictable device credential.</summary>
    Task<Secret> GenerateDeviceCodeAsync(TClient client, Scope? scope = null, CancellationToken cancellationToken = default);
    /// <summary>Generates a short code for the user to enter.</summary>
    Task<Secret> GenerateUserCodeAsync(TClient client, Scope? scope = null, CancellationToken cancellationToken = default);
    /// <summary>Computes the expiration deadline for a new authorization.</summary>
    Task<DateTimeOffset> ExpiresAtAsync(TClient client, Scope? scope = null, CancellationToken cancellationToken = default);
    /// <summary>Inserts a record under both keys atomically.</summary>
    Task<DeviceAuthorization<TClient, TUser>> SaveAsync(DeviceAuthorization<TClient, TUser> authorization, CancellationToken cancellationToken = default);
    /// <summary>Returns only the credential presented by the polling client.</summary>
    Task<DeviceAuthorization<TClient, TUser>?> GetByDeviceCodeAsync(string code, CancellationToken cancellationToken = default);
    /// <summary>Returns only the credential presented by the user.</summary>
    Task<DeviceAuthorization<TClient, TUser>?> GetByUserCodeAsync(string code, CancellationToken cancellationToken = default);
    /// <summary>Approves an existing unexpired pending record exactly once.</summary>
    Task<DeviceAuthorization<TClient, TUser>> ApproveAsync(DeviceAuthorizationKey key, TUser user, Scope? scope = null, CancellationToken cancellationToken = default);
    /// <summary>Denies an existing unexpired pending record exactly once.</summary>
    Task<DeviceAuthorization<TClient, TUser>> DenyAsync(DeviceAuthorizationKey key, CancellationToken cancellationToken = default);
    /// <summary>Atomically records the current poll time and its next interval.
    /// After a failed write the next GetByDeviceCodeAsync must see current state so the grant can distinguish a concurrent claim from a storage failure.</summary>
    Task<DeviceAuthorization<TClient, TUser>> UpdateLastPolledAsync(DeviceAuthorizationKey key, TimeSpan interval, CancellationToken cancellationToken = default);
    /// <summary>Atomically removes both indexes. Returns true only for the winner.</summary>
    Task<bool> RevokeAsync(DeviceAuthorizationKey key, CancellationToken cancellationToken = default);
}
