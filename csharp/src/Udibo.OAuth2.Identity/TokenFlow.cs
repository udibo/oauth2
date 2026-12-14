using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Identity;

/// <summary>Purpose namespace for single-use links. Applications may define additional values.</summary>
/// <example><code>
/// static Task&lt;TokenStatus.Valid?&gt; ConsumeAsync(TokenFlowService links, Secret token) =&gt;
///     links.ConsumeAsync(TokenPurpose.PasswordReset, token);
/// </code></example>
public readonly record struct TokenPurpose
{
    /// <summary>Create a case-sensitive purpose.</summary>
    public TokenPurpose(string value)
    {
        ArgumentException.ThrowIfNullOrEmpty(value);
        Value = value;
    }
    /// <summary>Storage key.</summary>
    public string Value { get; }
    /// <summary>Verify an email address.</summary>
    public static TokenPurpose EmailVerification { get; } = new("email-verification");
    /// <summary>Recover a password.</summary>
    public static TokenPurpose PasswordReset { get; } = new("password-reset");
    /// <summary>Remove a lockout.</summary>
    public static TokenPurpose AccountUnlock { get; } = new("account-unlock");
    /// <summary>Sign in with a link.</summary>
    public static TokenPurpose SignIn { get; } = new("signin");
    /// <inheritdoc/>
    public override string ToString() => Value ?? string.Empty;
}

/// <summary>Persisted link metadata. Store only the digest of the bearer token.</summary>
/// <example><code>
/// static Task&lt;TokenFlowRecord?&gt; FindAsync(ITokenFlowStore store, string tokenHash) =&gt; store.GetAsync(tokenHash);
/// </code></example>
public sealed class TokenFlowRecord
{
    /// <summary>Lowercase hexadecimal SHA-256 digest.</summary>
    public required string TokenHash { get; init; }
    /// <summary>Operation the link authorizes.</summary>
    public required TokenPurpose Purpose { get; init; }
    /// <summary>Account or other application subject.</summary>
    public required string Subject { get; init; }
    /// <summary>Additional non-credential fields bound to issuance.</summary>
    public JsonObject? Data { get; init; }
    /// <summary>Issue instant.</summary>
    public required DateTimeOffset CreatedAt { get; init; }
    /// <summary>First invalid instant.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }
    /// <summary>Successful claim time.</summary>
    public DateTimeOffset? ConsumedAt { get; init; }
    internal TokenFlowRecord Copy(DateTimeOffset? consumed = null) => new()
    {
        TokenHash = TokenHash,
        Purpose = Purpose,
        Subject = Subject,
        Data = Data?.DeepClone().AsObject(),
        CreatedAt = CreatedAt,
        ExpiresAt = ExpiresAt,
        ConsumedAt = consumed ?? ConsumedAt
    };
}

/// <summary>Atomic storage operations for one-time links.</summary>
/// <example><code>
/// static Task&lt;TokenFlowRecord?&gt; FindAsync(ITokenFlowStore store, string tokenHash) =&gt; store.GetAsync(tokenHash);
/// </code></example>
public interface ITokenFlowStore
{
    /// <summary>Persist a detached record.</summary>
    Task SaveAsync(TokenFlowRecord record, CancellationToken cancellationToken = default);
    /// <summary>Return a snapshot, including expired and consumed records, or null if unknown.</summary>
    Task<TokenFlowRecord?> GetAsync(string tokenHash, CancellationToken cancellationToken = default);
    /// <summary>Claim once and preserve the first successful timestamp.</summary>
    Task<bool> MarkConsumedAsync(string tokenHash, DateTimeOffset consumedAt, CancellationToken cancellationToken = default);
    /// <summary>Remove pending records only for this purpose and subject.</summary>
    Task DeleteBySubjectAsync(TokenPurpose purpose, string subject, CancellationToken cancellationToken = default);
    /// <summary>Atomically remove pending records for this pair and insert the new record. Concurrent calls leave exactly one pending record and preserve every consumed one.</summary>
    Task ReplacePendingAsync(TokenFlowRecord record, CancellationToken cancellationToken = default);
}

/// <summary>Process-local link store for testing. Retains consumed and expired records for inspection.</summary>
/// <example><code>
/// static TokenFlowService ForTests() =&gt; new(new MemoryTokenFlowStore());
/// </code></example>
public sealed class MemoryTokenFlowStore : ITokenFlowStore
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, TokenFlowRecord> records = new(StringComparer.Ordinal);
    /// <inheritdoc/>
    public Task SaveAsync(TokenFlowRecord record, CancellationToken cancellationToken = default) => WriteAsync(record, false, cancellationToken);
    /// <inheritdoc/>
    public Task ReplacePendingAsync(TokenFlowRecord record, CancellationToken cancellationToken = default) => WriteAsync(record, true, cancellationToken);
    private Task WriteAsync(TokenFlowRecord record, bool replace, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentException.ThrowIfNullOrEmpty(record.TokenHash);
        ArgumentException.ThrowIfNullOrEmpty(record.Purpose.Value);
        ArgumentException.ThrowIfNullOrEmpty(record.Subject);
        ct.ThrowIfCancellationRequested();
        var copy = record.Copy();
        lock (gate)
        {
            if (replace) RemovePending(record.Purpose, record.Subject);
            records[record.TokenHash] = copy;
        }
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task<TokenFlowRecord?> GetAsync(string tokenHash, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(records.GetValueOrDefault(tokenHash)?.Copy());
    }
    /// <inheritdoc/>
    public Task<bool> MarkConsumedAsync(string tokenHash, DateTimeOffset consumedAt, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!records.TryGetValue(tokenHash, out var record) || record.ConsumedAt != null) return Task.FromResult(false);
            records[tokenHash] = record.Copy(consumedAt);
            return Task.FromResult(true);
        }
    }
    /// <inheritdoc/>
    public Task DeleteBySubjectAsync(TokenPurpose purpose, string subject, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) RemovePending(purpose, subject);
        return Task.CompletedTask;
    }
    private void RemovePending(TokenPurpose purpose, string subject)
    {
        foreach (var record in records.Values)
            if (record.ConsumedAt == null && record.Purpose == purpose && record.Subject == subject) records.Remove(record.TokenHash);
    }
}

/// <summary>Link credential returned only at issuance.</summary>
/// <param name="Token">Bearer credential to deliver privately.</param>
/// <param name="ExpiresAt">First invalid instant.</param>
/// <example><code>
/// static bool Expired(CreatedToken value) =&gt; value.ExpiresAt &lt;= TimeProvider.System.GetUtcNow();
/// </code></example>
public sealed record CreatedToken(Secret Token, DateTimeOffset ExpiresAt);

#pragma warning disable CA1034 // Qualify the closed set of result cases with their parent type.
/// <summary>Outcome of inspecting a link. Only a valid link discloses account data.</summary>
/// <example><code>
/// static bool NeedsNewLink(TokenStatus status) =&gt; status is not TokenStatus.Valid;
/// </code></example>
public abstract record TokenStatus
{
    private TokenStatus() { }
    private protected abstract string CaseName { get; }
    /// <summary>Unknown token or mismatched purpose.</summary>
    /// <example><code>
    /// static bool IsInvalid(TokenStatus status) =&gt; status is TokenStatus.Invalid;
    /// </code></example>
    public sealed record Invalid : TokenStatus { private protected override string CaseName => nameof(Invalid); }
    /// <summary>Link is outside its lifetime.</summary>
    /// <example><code>
    /// static bool IsExpired(TokenStatus status) =&gt; status is TokenStatus.Expired;
    /// </code></example>
    public sealed record Expired : TokenStatus { private protected override string CaseName => nameof(Expired); }
    /// <summary>Link was previously claimed.</summary>
    /// <example><code>
    /// static bool IsConsumed(TokenStatus status) =&gt; status is TokenStatus.Consumed;
    /// </code></example>
    public sealed record Consumed : TokenStatus { private protected override string CaseName => nameof(Consumed); }
    /// <summary>Usable link bound to the specified subject and optional data.</summary>
    /// <param name="Subject">Account or application subject.</param>
    /// <param name="Data">Issuance metadata.</param>
    /// <example><code>
    /// static bool IsValid(TokenStatus status) =&gt; status is TokenStatus.Valid;
    /// </code></example>
    public sealed record Valid(string Subject, JsonObject? Data) : TokenStatus { private protected override string CaseName => nameof(Valid); }
}

#pragma warning restore CA1034
/// <summary>Issue, inspect and atomically claim single-use links.</summary>
/// <example><code>
/// static TokenFlowService ForTests() =&gt; new(new MemoryTokenFlowStore());
/// </code></example>
public sealed class TokenFlowService
{
    private readonly ITokenFlowStore store;
    private readonly TimeProvider clock;
    /// <summary>Use a shared store and the application's clock.</summary>
    public TokenFlowService(ITokenFlowStore store, TimeProvider? clock = null)
    {
        this.store = store ?? throw new ArgumentNullException(nameof(store));
        this.clock = clock ?? TimeProvider.System;
    }
    /// <summary>Invalidate all pending links for one purpose and subject.</summary>
    public Task InvalidateAsync(TokenPurpose purpose, string subject, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(purpose.Value);
        ArgumentException.ThrowIfNullOrEmpty(subject);
        return store.DeleteBySubjectAsync(purpose, subject, cancellationToken);
    }
    /// <summary>Issue a 256-bit random credential. Set invalidateExisting to replace all pending links for this subject and purpose.</summary>
    public async Task<CreatedToken> CreateAsync(TokenPurpose purpose, string subject, TimeSpan lifetime, JsonObject? data = null, bool invalidateExisting = false, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(purpose.Value);
        ArgumentException.ThrowIfNullOrEmpty(subject);
        cancellationToken.ThrowIfCancellationRequested();
        var token = Secret.RandomToken();
        var now = clock.GetUtcNow();
        var record = new TokenFlowRecord { TokenHash = token.Sha256Hash(), Purpose = purpose, Subject = subject, CreatedAt = now, ExpiresAt = now + lifetime, Data = data?.DeepClone().AsObject() };
        if (invalidateExisting) await store.ReplacePendingAsync(record, cancellationToken).ConfigureAwait(false);
        else await store.SaveAsync(record, cancellationToken).ConfigureAwait(false);
        return new(token, record.ExpiresAt);
    }

    /// <summary>Check a link without claiming it.</summary>
    public async Task<TokenStatus.Valid?> ValidateAsync(TokenPurpose purpose, Secret token, CancellationToken cancellationToken = default)
        => await InspectAsync(purpose, token, cancellationToken).ConfigureAwait(false) as TokenStatus.Valid;
    /// <summary>Return the subject and issuance data only for the caller that claimed the link.</summary>
    public async Task<TokenStatus.Valid?> ConsumeAsync(TokenPurpose purpose, Secret token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        return await ReadAsync(purpose, token, true, cancellationToken).ConfigureAwait(false) as TokenStatus.Valid;
    }
    /// <summary>Inspect link status. Restrict detailed failure information to trusted callers.</summary>
    public async Task<TokenStatus> InspectAsync(TokenPurpose purpose, Secret token, CancellationToken cancellationToken = default)
        => await ReadAsync(purpose, token, false, cancellationToken).ConfigureAwait(false);
    private async Task<TokenStatus> ReadAsync(TokenPurpose purpose, Secret token, bool consume, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentException.ThrowIfNullOrEmpty(purpose.Value);
        cancellationToken.ThrowIfCancellationRequested();
        if (token.Expose().Length == 0) return new TokenStatus.Invalid();
        string hash = token.Sha256Hash();
        var record = await store.GetAsync(hash, cancellationToken).ConfigureAwait(false);
        if (record == null || record.Purpose != purpose || record.TokenHash != hash || string.IsNullOrEmpty(record.Subject)) return new TokenStatus.Invalid();
        if (record.ConsumedAt != null) return new TokenStatus.Consumed();
        var now = clock.GetUtcNow();
        if (record.ExpiresAt.ToUnixTimeMilliseconds() <= now.ToUnixTimeMilliseconds()) return new TokenStatus.Expired();
        if (consume && !await store.MarkConsumedAsync(hash, now, cancellationToken).ConfigureAwait(false)) return new TokenStatus.Consumed();
        return new TokenStatus.Valid(record.Subject, record.Data?.DeepClone().AsObject());
    }
}
