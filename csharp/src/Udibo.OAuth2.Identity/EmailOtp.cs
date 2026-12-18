using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2.Identity;

/// <summary>A stored email code. Persist only the digest of the code.</summary>
/// <example><code>
/// static bool IsForSignIn(OtpRecord value) =&gt; value.Purpose == TokenPurpose.SignIn;
/// </code></example>
public sealed record OtpRecord
{
    /// <summary>Unique non-secret record identifier.</summary>
    public required string Id { get; init; }
    /// <summary>Folded destination address.</summary>
    public required string Email { get; init; }
    /// <summary>Operation authorized by this code.</summary>
    public required TokenPurpose Purpose { get; init; }
    /// <summary>Account identifier this code was issued for, when account-bound. Stores persist it: a code verifies only for the subject it was issued with.</summary>
    public string? Subject { get; init; }
    /// <summary>SHA-256 digest over purpose, address and code separated by line feeds.</summary>
    public required Secret CodeHash { get; init; }
    /// <summary>First invalid instant.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }
    /// <summary>Number of recorded attempts.</summary>
    public int Attempts { get; init; }
    /// <summary>Number of guesses permitted, including the final valid attempt.</summary>
    public required int MaxAttempts { get; init; }
    /// <summary>Issue instant for ordering competing requests.</summary>
    public required DateTimeOffset CreatedAt { get; init; }
}

/// <summary>Atomic email code storage keyed by normalized email and purpose.</summary>
/// <example><code>
/// static Task&lt;OtpRecord?&gt; PendingAsync(IOtpStore store, string email) =&gt;
///     store.FindActiveAsync(email, TokenPurpose.SignIn);
/// </code></example>
public interface IOtpStore
{
    /// <summary>Insert an active record.</summary>
    Task CreateAsync(OtpRecord record, CancellationToken cancellationToken = default);
    /// <summary>Return the newest active record, including an expired record, breaking ties by insertion order.</summary>
    Task<OtpRecord?> FindActiveAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default);
    /// <summary>
    /// Atomically increment attempts and return the new count or zero for an unknown ID. Unknown IDs must take the
    /// same atomic persistence path rather than an in-process pre-check because verification uses one to equalize
    /// missing-record and live-record failures.
    /// </summary>
    Task<int> RecordAttemptAsync(string id, CancellationToken cancellationToken = default);
    /// <summary>Claim the active ID once, retiring every older or equally old active record of the same pair atomically.</summary>
    Task<bool> ConsumeAsync(string id, CancellationToken cancellationToken = default);
    /// <summary>Invalidate just one delivery attempt.</summary>
    Task InvalidateByIdAsync(string id, CancellationToken cancellationToken = default);
    /// <summary>Invalidate every code for one address and purpose.</summary>
    Task InvalidateAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default);
}

/// <summary>Thread-safe in-memory email code store for tests. Retains inactive records for counting concurrent attempts.</summary>
/// <example><code>
/// static IOtpStore ForTests() =&gt; new MemoryOtpStore();
/// </code></example>
public sealed class MemoryOtpStore : IOtpStore
{
    private readonly bool oneActiveCode;
    /// <summary>Keep overlapping requests until consumed or invalidated.</summary>
    public MemoryOtpStore() { }
    /// <summary>Choose whether creating a code immediately replaces all earlier requests for this address and purpose.</summary>
    public MemoryOtpStore(bool oneActiveCode) => this.oneActiveCode = oneActiveCode;
    private readonly Lock gate = new();
    private readonly Dictionary<string, OtpRecord> records = new(StringComparer.Ordinal);
    private readonly List<string> active = [];
    /// <inheritdoc/>
    public Task CreateAsync(OtpRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            records.Add(record.Id, record);
            if (oneActiveCode) active.RemoveAll(key => records[key].Email == record.Email && records[key].Purpose == record.Purpose);
            active.Add(record.Id);
        }
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task<OtpRecord?> FindActiveAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            OtpRecord? latest = null;
            foreach (var id in active)
            {
                var item = records[id];
                if (item.Email == email && item.Purpose == purpose && (latest == null || item.CreatedAt >= latest.CreatedAt)) latest = item;
            }
            return Task.FromResult(latest);
        }
    }
    /// <inheritdoc/>
    public Task<int> RecordAttemptAsync(string id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!records.TryGetValue(id, out var item)) return Task.FromResult(0);
            var next = checked(item.Attempts + 1);
            records[id] = item with { Attempts = next };
            return Task.FromResult(next);
        }
    }
    /// <inheritdoc/>
    public Task<bool> ConsumeAsync(string id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!active.Remove(id)) return Task.FromResult(false);
            var chosen = records[id];
            active.RemoveAll(key => records[key].Email == chosen.Email && records[key].Purpose == chosen.Purpose && records[key].CreatedAt <= chosen.CreatedAt);
            return Task.FromResult(true);
        }
    }
    /// <inheritdoc/>
    public Task InvalidateByIdAsync(string id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) active.Remove(id);
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task InvalidateAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) active.RemoveAll(key => records[key].Email == email && records[key].Purpose == purpose);
        return Task.CompletedTask;
    }
}

/// <summary>Internal verification detail. Present the same refusal for every failure to unauthenticated callers.</summary>
/// <example><code>
/// static bool Verified(VerifyOtpResult value) =&gt; value == VerifyOtpResult.Success;
/// </code></example>
public enum VerifyOtpResult
{
    /// <summary>Missing or incorrect code.</summary>
    Invalid,
    /// <summary>Past its deadline.</summary>
    Expired,
    /// <summary>Attempt budget exhausted.</summary>
    Locked,
    /// <summary>Code accepted and consumed.</summary>
    Success
}

/// <summary>Metadata for a newly delivered code.</summary>
/// <param name="Id">Identifier for invalidating this particular delivery.</param>
/// <param name="ExpiresAt">First invalid instant.</param>
/// <example><code>
/// static bool Expired(RequestedOtp value) =&gt; value.ExpiresAt &lt;= TimeProvider.System.GetUtcNow();
/// </code></example>
public sealed record RequestedOtp(string Id, DateTimeOffset ExpiresAt);

/// <summary>Short-lived numeric email codes. Configure request throttling in addition to the per-code attempt budget.</summary>
/// <example><code>
/// static Task&lt;VerifyOtpResult&gt; CheckAsync(EmailOtpService service, string email, Secret code) =&gt;
///     service.VerifyAsync(email, TokenPurpose.SignIn, code);
/// </code></example>
public sealed class EmailOtpService
{
    // UUIDv4 always has version and variant bits, so the nil UUID cannot identify a real code.
    private const string DummyAttemptId = "00000000-0000-0000-0000-000000000000";
    private readonly IOtpStore store;
    private readonly TimeProvider clock;
    private readonly int digits;
    private readonly TimeSpan lifetime;
    private readonly int maxAttempts;
    private readonly IRateLimiter? limiter;
    internal bool HasLimiter => limiter != null;
    private readonly bool logOnly;
    /// <summary>Default to six digits, ten minutes and five attempts. A standalone service can take an additional request limiter.</summary>
    public EmailOtpService(IOtpStore store, TimeProvider? clock = null, int digits = 6, TimeSpan? lifetime = null, int maxAttempts = 5, IRateLimiter? limiter = null, bool logOnly = false)
    {
        this.store = store ?? throw new ArgumentNullException(nameof(store));
        this.clock = clock ?? TimeProvider.System;
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(digits);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(digits, 64);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxAttempts);
        this.digits = digits;
        this.lifetime = lifetime ?? TimeSpan.FromMinutes(10);
        if (this.lifetime < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(lifetime));
        this.maxAttempts = maxAttempts;
        this.limiter = limiter;
        this.logOnly = logOnly;
    }
    internal static string RateKey(TokenPurpose purpose, string email) => "otp:" + purpose.Value + ":" + Identifiers.FoldEmail(email);
    private static Secret Digest(string email, TokenPurpose purpose, Secret code)
    {
        var input = Encoding.UTF8.GetBytes(purpose.Value + "\n" + email + "\n" + code.Expose());
        try { return new Secret(Convert.ToHexStringLower(SHA256.HashData(input))); }
        finally { CryptographicOperations.ZeroMemory(input); }
    }
    /// <summary>Replace earlier codes and deliver the plaintext only through the supplied callback.</summary>
    public Task<RequestedOtp> RequestAsync(string email, TokenPurpose purpose, Func<Secret, RequestedOtp, CancellationToken, Task> deliverAsync, CancellationToken cancellationToken = default)
        => RequestForSubjectAsync(email, purpose, null, deliverAsync, cancellationToken);
    /// <summary>Issue a code bound to <paramref name="subject"/>, the local account it is meant for. <see cref="VerifyForSubjectAsync"/> accepts it only with the same subject, and <see cref="VerifyAsync"/> only when <paramref name="subject"/> is null. Stores must persist <see cref="OtpRecord.Subject"/>.</summary>
    public async Task<RequestedOtp> RequestForSubjectAsync(string email, TokenPurpose purpose, string? subject, Func<Secret, RequestedOtp, CancellationToken, Task> deliverAsync, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(deliverAsync);
        ArgumentException.ThrowIfNullOrEmpty(purpose.Value);
        var address = Identifiers.FoldEmail(email);
        ArgumentException.ThrowIfNullOrEmpty(address);
        var ct = cancellationToken;
        if (limiter != null)
        {
            try
            {
                var limit = await limiter.CheckAsync(RateKey(purpose, address), ct).ConfigureAwait(false);
                if (!limit.Allowed && !logOnly) throw new IdentityException(IdentityErrorCode.RateLimited, limit.RetryAfter);
            }
            catch (IdentityException) { throw; }
#pragma warning disable CA1031 // The limiter is an application hook. Only observation mode tolerates backend failure.
            catch (Exception e) when (!ct.IsCancellationRequested) { if (!logOnly) throw new IdentityException(IdentityErrorCode.RateLimited, TimeSpan.FromSeconds(1), innerException: e); }
#pragma warning restore CA1031
        }
        await store.InvalidateAsync(address, purpose, ct).ConfigureAwait(false);
        var code = new Secret(RandomNumberGenerator.GetString("0123456789", digits));
        var now = clock.GetUtcNow();
        var result = new RequestedOtp(Guid.NewGuid().ToString("D"), now + lifetime);
        await store.CreateAsync(new() { Id = result.Id, Email = address, Purpose = purpose, Subject = subject, CodeHash = Digest(address, purpose, code), ExpiresAt = result.ExpiresAt, MaxAttempts = maxAttempts, CreatedAt = now }, ct).ConfigureAwait(false);
        await deliverAsync(code, result, ct).ConfigureAwait(false);
        return result;
    }
    /// <summary>Remove all outstanding codes for one address and purpose.</summary>
    public Task InvalidateAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default) => store.InvalidateAsync(Identifiers.FoldEmail(email), purpose, cancellationToken);
    /// <summary>Remove one specific delivery without affecting overlapping requests.</summary>
    public Task InvalidateCodeAsync(string id, CancellationToken cancellationToken = default) => store.InvalidateByIdAsync(id, cancellationToken);
    /// <summary>Check a presented code and consume it exactly once after an atomic attempt reservation.</summary>
    public Task<VerifyOtpResult> VerifyAsync(string email, TokenPurpose purpose, Secret code, CancellationToken cancellationToken = default)
        => VerifyForSubjectAsync(email, purpose, null, code, cancellationToken);
    /// <summary>Check a code issued by <see cref="RequestForSubjectAsync"/>. A code issued for another subject is refused as <see cref="VerifyOtpResult.Invalid"/>, recording the same attempt as a missing code.</summary>
    public async Task<VerifyOtpResult> VerifyForSubjectAsync(string email, TokenPurpose purpose, string? subject, Secret code, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentException.ThrowIfNullOrEmpty(purpose.Value);
        var address = Identifiers.FoldEmail(email);
        var text = new string(code.Expose().Where(c => !Identifiers.Whitespace.Contains(c, StringComparison.Ordinal)).ToArray());
        var submitted = Digest(address, purpose, text == Secret.Placeholder ? new Secret(string.Empty) : new Secret(text));
        var ct = cancellationToken;
        var record = await store.FindActiveAsync(address, purpose, ct).ConfigureAwait(false);
        if (record == null || record.Email != address || record.Purpose != purpose || !string.Equals(record.Subject, subject, StringComparison.Ordinal))
        {
            _ = await store.RecordAttemptAsync(DummyAttemptId, ct).ConfigureAwait(false);
            _ = submitted.Matches(submitted);
            return VerifyOtpResult.Invalid;
        }
        if (Expiry.IsExpired(clock, record.ExpiresAt)) return VerifyOtpResult.Expired;
        var attempts = await store.RecordAttemptAsync(record.Id, ct).ConfigureAwait(false);
        if (attempts <= 0) return VerifyOtpResult.Invalid;
        if (attempts <= record.MaxAttempts && text.Length > 0 && text != Secret.Placeholder && record.CodeHash.Matches(submitted))
            return await store.ConsumeAsync(record.Id, ct).ConfigureAwait(false) ? VerifyOtpResult.Success : VerifyOtpResult.Invalid;
        if (attempts < record.MaxAttempts) return VerifyOtpResult.Invalid;
        await store.InvalidateAsync(address, purpose, ct).ConfigureAwait(false);
        return VerifyOtpResult.Locked;
    }
}
