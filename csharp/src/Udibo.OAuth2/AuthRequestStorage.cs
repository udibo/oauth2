using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Immutable pending sign-in state, including the PKCE verifier and any session being replaced.</summary>
/// <example><code>
/// static Task&lt;AuthRequestRecord?&gt; ClaimAsync(IAuthRequestStorage pending, string state) =&gt;
///     pending.TakeAsync(state);
/// </code></example>
public sealed class AuthRequestRecord
{
    /// <summary>Default pending-request lifetime.</summary>
    public static TimeSpan Lifetime { get; } = TimeSpan.FromMinutes(10);

    /// <summary>Creates a request with a nonempty verifier and an explicit creation time.</summary>
    public AuthRequestRecord(Secret codeVerifier, DateTimeOffset createdAt)
    {
        ArgumentNullException.ThrowIfNull(codeVerifier);
        if (codeVerifier.Expose().Length == 0) throw new ArgumentException("Missing verifier.", nameof(codeVerifier));
        CodeVerifier = codeVerifier;
        CreatedAt = createdAt;
    }

    /// <summary>Verifier for this authorization attempt.</summary>
    public Secret CodeVerifier { get; }
    /// <summary>Destination to validate before redirecting after sign-in.</summary>
    public string? ReturnTo { get; init; }
    /// <summary>Requested scopes.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Maximum authentication age in seconds. Explicit null disables a configured default.</summary>
    public Presence<long> MaxAge
    {
        get; init
        {
            if (value.HasValue && value.Value is < 0 or > 9007199254740991) throw new ArgumentOutOfRangeException(nameof(value));
            field = value;
        }
    }
    /// <summary>Whether forwarded parameters let the browser choose scope. With max_age, treat absence as true and require an ID token unless explicitly false.</summary>
    public bool? ScopeForwarded { get; init; }
    /// <summary>Session to retire after successful sign-in.</summary>
    public Secret? ReplacesSession
    {
        get; init
        {
            if (value is not null && value.Expose().Length == 0) throw new ArgumentException("Empty replacement session.", nameof(value));
            field = value;
        }
    }
    /// <summary>Wall-clock instant when this request began.</summary>
    public DateTimeOffset CreatedAt { get; }
    /// <summary>Checks the ten-minute callback window, refusing future records.</summary>
    public bool IsLive(TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return IsLive(clock, Lifetime);
    }
    /// <summary>Check an application-specific lifetime. A future creation time is always refused.</summary>
    public bool IsLive(TimeProvider clock, TimeSpan lifetime)
    {
        ArgumentNullException.ThrowIfNull(clock);
        ValidateLifetime(lifetime);
        return LiveAt(clock.GetUtcNow().ToUnixTimeMilliseconds(), lifetime);
    }

    internal static void ValidateLifetime(TimeSpan lifetime)
    {
        if (lifetime != Timeout.InfiniteTimeSpan && lifetime < TimeSpan.FromMilliseconds(1))
            throw new ArgumentOutOfRangeException(nameof(lifetime));
    }

    internal bool LiveAt(long now, TimeSpan lifetime)
    {
        var age = now - CreatedAt.ToUnixTimeMilliseconds();
        return age >= 0 && (lifetime == Timeout.InfiniteTimeSpan || age < lifetime.Ticks / TimeSpan.TicksPerMillisecond);
    }

    /// <summary>Creates the explicit persistence form. Protect this record at rest.</summary>
    public StoredAuthRequestRecord ToStored() => new(this);
}

/// <summary>Storage boundary for a pending authorization. Only ExposeJson writes raw credentials.</summary>
/// <example><code>
/// static AuthRequestRecord Load(StoredAuthRequestRecord stored) =&gt; stored.Restore();
/// </code></example>
public sealed class StoredAuthRequestRecord
{
    private readonly AuthRequestRecord record;
    internal StoredAuthRequestRecord(AuthRequestRecord record) => this.record = record;

    /// <summary>Returns the immutable request with wrapped credentials.</summary>
    public AuthRequestRecord Restore() => record;

    /// <summary>Creates a fresh, secret-bearing storage object. Never log the result.</summary>
    public JsonObject ExposeJson()
    {
        var result = new JsonObject { ["codeVerifier"] = record.CodeVerifier.Expose(), ["createdAt"] = record.CreatedAt.ToUnixTimeMilliseconds() };
        if (record.ReturnTo != null) result["returnTo"] = record.ReturnTo;
        if (record.Scope != null) result["scope"] = record.Scope.ToString();
        if (record.MaxAge.IsPresent) result["maxAge"] = record.MaxAge.HasValue ? JsonValue.Create(record.MaxAge.Value) : null;
        if (record.ScopeForwarded is { } forwarded) result["scopeForwarded"] = forwarded;
        if (record.ReplacesSession is { } session) result["replacesSession"] = session.Expose();
        return result;
    }

    /// <summary>Parses the case-sensitive storage representation. Rejects invalid fields before restoring credentials.</summary>
    public static StoredAuthRequestRecord FromJson(JsonObject value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Options?.PropertyNameCaseInsensitive == true) throw new JsonException("Case-sensitive storage required.");
        T Read<T>(string name) => value[name] is JsonValue item && item.TryGetValue<T>(out var field) && field is not null ? field : throw new JsonException("Invalid authorization request field.");
        long Integer(string name) => value[name] is JsonValue item && item.TryGetValue<int>(out var small) ? small : Read<long>(name);
        var request = new AuthRequestRecord(new(Read<string>("codeVerifier")), DateTimeOffset.FromUnixTimeMilliseconds(Integer("createdAt")))
        {
            ReturnTo = value["returnTo"] is not null ? Read<string>("returnTo") : null,
            Scope = value["scope"] is not null ? Scope.Parse(Read<string>("scope")) : null,
            MaxAge = !value.ContainsKey("maxAge") ? default : value["maxAge"] is null ? Presence<long>.Null : Presence<long>.FromValue(Integer("maxAge")),
            ScopeForwarded = value["scopeForwarded"] is not null ? Read<bool>("scopeForwarded") : null,
            ReplacesSession = value["replacesSession"] is not null ? new(Read<string>("replacesSession")) : null
        };
        return request.ToStored();
    }
}

/// <summary>Pending authorization requests keyed by caller-presented state. Each client must have an isolated namespace.</summary>
/// <example><code>
/// static Task&lt;AuthRequestRecord?&gt; ClaimAsync(IAuthRequestStorage pending, string state) =&gt;
///     pending.TakeAsync(state);
/// </code></example>
public interface IAuthRequestStorage
{
    /// <summary>Reads a request without consuming it.</summary>
    Task<AuthRequestRecord?> GetAsync(string state, CancellationToken cancellationToken = default);
    /// <summary>Stores or replaces the request for this state.</summary>
    Task SetAsync(string state, AuthRequestRecord value, CancellationToken cancellationToken = default);
    /// <summary>Atomically reads and removes the record. Only one callback sharing this storage can receive it. Independent browser cookie snapshots cannot coordinate. Use server-side storage for cross-request exclusion.</summary>
    Task<AuthRequestRecord?> TakeAsync(string state, CancellationToken cancellationToken = default);
    /// <summary>Removes a single pending request, if present.</summary>
    Task DeleteAsync(string state, CancellationToken cancellationToken = default);
    /// <summary>Clears private state or prunes expired entries when shared among users.</summary>
    Task ClearAsync(CancellationToken cancellationToken = default);
}

/// <summary>Thread-safe bounded storage for a single client. Use a fresh instance for each client.</summary>
/// <example><code>
/// static IAuthRequestStorage Pending(TimeProvider clock) =&gt; new MemoryAuthRequestStorage(clock, shared: true);
/// </code></example>
public sealed class MemoryAuthRequestStorage : IAuthRequestStorage
{
    private sealed class State
    {
        internal readonly Lock Gate = new();
        internal readonly LinkedList<string> Order = new();
        internal readonly Dictionary<string, (LinkedListNode<string> Node, StoredAuthRequestRecord Value)> Entries = new(StringComparer.Ordinal);
        internal void Remove(string key)
        {
            if (Entries.Remove(key, out var entry)) Order.Remove(entry.Node);
        }
    }
    private readonly State data = new();
    private readonly int capacity;
    private readonly TimeProvider clock;
    private readonly bool shared;
    private readonly TimeSpan lifetime;
    /// <summary>Configures the record cap and time source. Set shared to true to preserve other users' pending sign-ins on clear.</summary>
    public MemoryAuthRequestStorage(TimeProvider? clock = null, int maxEntries = 1000, bool shared = false, TimeSpan? lifetime = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries);
        this.clock = clock ?? TimeProvider.System;
        capacity = maxEntries;
        this.shared = shared;
        this.lifetime = lifetime ?? AuthRequestRecord.Lifetime;
        AuthRequestRecord.ValidateLifetime(this.lifetime);
    }
    private MemoryAuthRequestStorage(MemoryAuthRequestStorage source) : this(source.clock, source.capacity, source.shared, source.lifetime) => data = source.data;
    /// <summary>Opens another handle over this client's state.</summary>
    public MemoryAuthRequestStorage OpenHandle() => new(this);

    private AuthRequestRecord? Read(string state, bool consume, CancellationToken cancellationToken)
    {
        lock (data.Gate)
        {
            var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
            cancellationToken.ThrowIfCancellationRequested();
            if (string.IsNullOrEmpty(state) || state == Secret.Placeholder || !data.Entries.TryGetValue(state, out var entry)) return null;
            var request = entry.Value.Restore();
            bool live = request.LiveAt(now, lifetime);
            if (consume || !live) data.Remove(state);
            return live ? request : null;
        }
    }
    /// <inheritdoc/>
    public Task<AuthRequestRecord?> GetAsync(string state, CancellationToken cancellationToken = default) => Task.FromResult(Read(state, false, cancellationToken));
    /// <inheritdoc/>
    public Task<AuthRequestRecord?> TakeAsync(string state, CancellationToken cancellationToken = default) => Task.FromResult(Read(state, true, cancellationToken));
    /// <inheritdoc/>
    public Task DeleteAsync(string state, CancellationToken cancellationToken = default)
    {
        lock (data.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            data.Remove(state);
        }
        return Task.CompletedTask;
    }
    private void Prune(long now)
    {
        foreach (var entry in data.Entries)
            if (!entry.Value.Value.Restore().LiveAt(now, lifetime)) data.Remove(entry.Key);
    }
    /// <inheritdoc/>
    public Task SetAsync(string state, AuthRequestRecord value, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(state);
        ArgumentNullException.ThrowIfNull(value);
        if (state == Secret.Placeholder) throw new ArgumentException("Invalid state.", nameof(state));
        lock (data.Gate)
        {
            var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
            cancellationToken.ThrowIfCancellationRequested();
            data.Remove(state);
            if (!value.LiveAt(now, lifetime)) return Task.CompletedTask;
            if (data.Entries.Count >= capacity) Prune(now);
            if (data.Entries.Count >= capacity) data.Remove(data.Order.First!.Value);
            data.Entries.Add(state, (data.Order.AddLast(state), value.ToStored()));
        }
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task ClearAsync(CancellationToken cancellationToken = default)
    {
        lock (data.Gate)
        {
            var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
            cancellationToken.ThrowIfCancellationRequested();
            if (shared) Prune(now);
            else
            {
                data.Entries.Clear();
                data.Order.Clear();
            }
        }
        return Task.CompletedTask;
    }
}
