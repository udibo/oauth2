using System.Buffers.Text;
using System.Security.Cryptography;

namespace Udibo.OAuth2;

/// <summary>Write capability valid only for the duration of a refresh callback.</summary>
/// <example><code>
/// static Task&lt;bool&gt; SignOutAsync(IRefreshLockStore store, Secret cookie, Secret refresh) =&gt;
///     store.WithRefreshLockAsync(cookie, (lease, ct) =&gt; lease.DestroyAsync(refresh, ct));
/// </code></example>
public interface IRefreshLease
{
    /// <summary>Replace a live session atomically while holding the lock. Otherwise throw invalid_grant.</summary>
    Task<Secret> UpdateAsync(SessionData data, CancellationToken cancellationToken = default);
    /// <summary>Atomically destroy only if the lock is still held and the refresh credential still matches.</summary>
    Task<bool> DestroyAsync(Secret refreshToken, CancellationToken cancellationToken = default);
}

/// <summary>Serialize refresh across callers sharing the same session.</summary>
/// <example><code>
/// static Task&lt;bool&gt; SignOutAsync(IRefreshLockStore store, Secret cookie, Secret refresh) =&gt;
///     store.WithRefreshLockAsync(cookie, (lease, ct) =&gt; lease.DestroyAsync(refresh, ct));
/// </code></example>
public interface IRefreshLockStore : ISessionStore
{
    /// <summary>Serialize callbacks per stable cookie without blocking other cookies or ordinary session operations.
    /// Release even on exception. Re-read inside the callback and write through the lease, which must reject
    /// writes after expiry or callback completion, including while another caller holds the lock.</summary>
    Task<T> WithRefreshLockAsync<T>(Secret cookieValue, Func<IRefreshLease, CancellationToken, Task<T>> refresh, CancellationToken cancellationToken = default);
}

/// <summary>Terminate sessions targeted by a verified OpenID Provider logout.</summary>
/// <example><code>
/// static Task&lt;int&gt; EndSessionsAsync(IBackchannelLogoutStore store, LogoutCriteria logout) =&gt;
///     store.DestroyByLogoutAsync(logout);
/// </code></example>
public interface IBackchannelLogoutStore : ISessionStore
{
    /// <summary>Remove matching sessions and return the number destroyed. Use a store per trusted issuer.</summary>
    Task<int> DestroyByLogoutAsync(LogoutCriteria criteria, CancellationToken cancellationToken = default);
}

/// <summary>Provider identifiers from a verified logout token.</summary>
/// <example><code>
/// static Task&lt;int&gt; EndSessionsAsync(IBackchannelLogoutStore store, LogoutCriteria logout) =&gt;
///     store.DestroyByLogoutAsync(logout);
/// </code></example>
public sealed record LogoutCriteria
{
    /// <summary>Require at least one nonempty subject or session ID.</summary>
    public LogoutCriteria(string? subject = null, string? sid = null)
    {
        if (subject is null && sid is null || subject is { Length: 0 } || sid is { Length: 0 }) throw new ArgumentException("Expected a logout subject or session ID.");
        Subject = subject; Sid = sid is null ? null : new(sid);
    }
    /// <summary>OpenID Provider subject.</summary>
    public string? Subject { get; }
    /// <summary>OpenID Provider session identifier.</summary>
    public Secret? Sid { get; }
    /// <summary>Match the provider session, or a subject when the session lacks an ID or the provider logs out the entire subject.</summary>
    public bool Matches(SessionData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (Sid is not null && data.Sid is not null) return Sid.Matches(data.Sid);
        return Subject != null && data.Subject == Subject;
    }
}

/// <summary>Single-process sessions for testing and local development. All sessions are lost on restart.</summary>
/// <example><code>
/// static ISessionStore ForTests() =&gt; new MemorySessionStore();
/// </code></example>
public sealed class MemorySessionStore : IRefreshLockStore, IBackchannelLogoutStore
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, SessionData> sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Lease> held = new(StringComparer.Ordinal);
    private readonly TimeProvider clock;
    private readonly long started;
    private readonly int? duration;
    private readonly int? wait;
    /// <summary>By default a refresh lock lasts until the callback returns. Optional bounds use whole milliseconds.</summary>
    public MemorySessionStore(TimeProvider? clock = null, TimeSpan? refreshLease = null, TimeSpan? refreshLockWait = null)
    {
        static int? Bound(TimeSpan? value, string parameter) => value == null ? null :
            value.Value.Ticks % TimeSpan.TicksPerMillisecond == 0 && value.Value.TotalMilliseconds is > 0 and <= int.MaxValue ? (int)value.Value.TotalMilliseconds : throw new ArgumentOutOfRangeException(parameter);
        this.clock = clock ?? TimeProvider.System;
        started = this.clock.GetTimestamp();
        duration = Bound(refreshLease, nameof(refreshLease));
        wait = Bound(refreshLockWait, nameof(refreshLockWait));
    }
    private long Now => clock.GetElapsedTime(started).Ticks / TimeSpan.TicksPerMillisecond;
    /// <inheritdoc/>
    public Task<Secret> CreateAsync(SessionData data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(data);
        cancellationToken.ThrowIfCancellationRequested();
        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        lock (gate) sessions.Add(id, data);
        return Task.FromResult(new Secret(id));
    }
    /// <inheritdoc/>
    public Task<SessionData?> ReadAsync(Secret cookieValue, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cookieValue);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(sessions.GetValueOrDefault(cookieValue.Expose()));
    }
    /// <inheritdoc/>
    public Task<Secret> UpdateAsync(Secret cookieValue, SessionData data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cookieValue);
        ArgumentNullException.ThrowIfNull(data);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!sessions.ContainsKey(cookieValue.Expose())) throw new OAuth2Exception(ErrorCode.InvalidGrant);
            sessions[cookieValue.Expose()] = data;
        }
        return Task.FromResult(cookieValue);
    }
    /// <inheritdoc/>
    public Task DestroyAsync(Secret cookieValue, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cookieValue);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) sessions.Remove(cookieValue.Expose());
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task<int> DestroyByLogoutAsync(LogoutCriteria criteria, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(criteria);
        cancellationToken.ThrowIfCancellationRequested();
        int removed = 0;
        lock (gate)
            foreach (var item in sessions)
                if (criteria.Matches(item.Value) && sessions.Remove(item.Key)) removed++;
        return Task.FromResult(removed);
    }
    private sealed class Lease(MemorySessionStore owner, Secret cookie, long expiresAt) : IRefreshLease
    {
        internal long ExpiresAt { get; private set; } = expiresAt;
        internal TaskCompletionSource Released { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Current => owner.held.GetValueOrDefault(cookie.Expose()) == this;
        internal void Renew(object? state)
        {
            lock (owner.gate)
            {
                if (!Current) return;
#pragma warning disable CA1031 // A timer callback cannot propagate a failing time provider. Revoke the lease.
                try
                {
                    long now = owner.Now;
                    if (now < ExpiresAt) { ExpiresAt = now + owner.duration!.Value; return; }
                }
                catch (Exception) { }
#pragma warning restore CA1031
                owner.held.Remove(cookie.Expose());
                Released.TrySetResult();
            }
        }
        public Task<Secret> UpdateAsync(SessionData data, CancellationToken cancellationToken = default)
        {
            lock (owner.gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!Current || owner.Now >= ExpiresAt) throw new OAuth2Exception(ErrorCode.InvalidGrant);
                return owner.UpdateAsync(cookie, data, cancellationToken);
            }
        }
        public Task<bool> DestroyAsync(Secret refreshToken, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(refreshToken);
            lock (owner.gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Task.FromResult(Current && owner.Now < ExpiresAt && owner.sessions.GetValueOrDefault(cookie.Expose())?.RefreshToken?.Matches(refreshToken) == true && owner.sessions.Remove(cookie.Expose()));
            }
        }
    }
    private async Task<Lease> AcquireAsync(Secret cookie, CancellationToken ct)
    {
        long deadline = wait is { } ms ? Now + ms : long.MaxValue;
        while (true)
        {
            Task released;
            long until, now;
            bool expiresFirst;
            lock (gate)
            {
                ct.ThrowIfCancellationRequested();
                now = Now;
                if (!held.TryGetValue(cookie.Expose(), out var existing) || now >= existing.ExpiresAt)
                {
                    existing?.Released.TrySetResult();
                    return held[cookie.Expose()] = new(this, cookie, duration is { } ttl ? now + ttl : long.MaxValue);
                }
                if (now >= deadline) throw new TimeoutException("Timed out waiting for the session refresh lock.");
                released = existing.Released.Task;
                expiresFirst = existing.ExpiresAt <= deadline;
                until = Math.Min(existing.ExpiresAt, deadline);
            }
            if (until == long.MaxValue) await released.WaitAsync(ct).ConfigureAwait(false);
            else
            {
                try { await released.WaitAsync(TimeSpan.FromMilliseconds(Math.Min(int.MaxValue, until - now)), clock, ct).ConfigureAwait(false); }
                catch (TimeoutException) when (expiresFirst) { continue; }
            }
        }
    }
    /// <inheritdoc/>
    public async Task<T> WithRefreshLockAsync<T>(Secret cookieValue, Func<IRefreshLease, CancellationToken, Task<T>> refresh, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cookieValue);
        ArgumentNullException.ThrowIfNull(refresh);
        var lease = await AcquireAsync(cookieValue, cancellationToken).ConfigureAwait(false);
        try
        {
            var period = TimeSpan.FromMilliseconds(Math.Max(1, duration.GetValueOrDefault() / 3));
            using var timer = duration.HasValue ? clock.CreateTimer(lease.Renew, null, period, period) : null;
            return await refresh(lease, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            lock (gate)
            {
                if (lease.Current) held.Remove(cookieValue.Expose());
                lease.Released.TrySetResult();
            }
        }
    }
}
