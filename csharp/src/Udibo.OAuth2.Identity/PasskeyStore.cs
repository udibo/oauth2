using System.Collections.Immutable;

namespace Udibo.OAuth2.Identity;

/// <summary>Registered WebAuthn credential with its original COSE public key.</summary>
/// <param name="CredentialId">Unpadded base64url credential ID.</param>
/// <param name="UserId">Owner's subject.</param>
/// <param name="RpId">Relying party domain.</param>
/// <param name="PublicKey">Encoded COSE key.</param>
/// <param name="CreatedAt">Registration time.</param>
/// <example><code>
/// static Task&lt;System.Collections.Immutable.ImmutableArray&lt;Passkey&gt;&gt; ListAsync(IPasskeyStore store, string id) =&gt;
///     store.ListAsync(id, "app.example");
/// </code></example>
public sealed record Passkey(string CredentialId, string UserId, string RpId, ImmutableArray<byte> PublicKey, DateTimeOffset CreatedAt)
{
    /// <summary>Latest accepted signature counter.</summary>
    public uint SignCount { get; init; }
    /// <summary>Transport hints from the authenticator.</summary>
    public ImmutableArray<string> Transports { get; init; } = [];
    /// <summary>Unauthenticated model identifier for display only, decoded in network byte order.</summary>
    public Guid Aaguid { get; init; }
    /// <summary>Backup eligibility fixed at registration.</summary>
    public bool MultiDevice { get; init; }
    /// <summary>Backup state from the latest ceremony.</summary>
    public bool BackedUp { get; init; }
    /// <summary>Account owner's display label.</summary>
    public string Name { get; init; } = "Passkey";
    /// <summary>Last accepted assertion time.</summary>
    public DateTimeOffset? LastUsedAt { get; init; }
}

/// <summary>Atomic insertion outcome.</summary>
/// <example><code>
/// static bool Saved(PasskeyAddResult value) =&gt; value == PasskeyAddResult.Added;
/// </code></example>
public enum PasskeyAddResult
{
    /// <summary>The credential was registered.</summary>
    Added = 2,
    /// <summary>The credential ID already exists.</summary>
    Duplicate = 0,
    /// <summary>The account has no free slots.</summary>
    LimitReached
}

/// <summary>Conditional assertion update.</summary>
/// <param name="PreviousSignCount">Counter used during verification.</param>
/// <param name="SignCount">New counter.</param>
/// <param name="BackedUp">Current backup state.</param>
/// <param name="UsedAt">Time of verification.</param>
/// <example><code>
/// static bool CounterAdvanced(PasskeyUse value) =&gt; value.SignCount &gt; value.PreviousSignCount;
/// </code></example>
public sealed record PasskeyUse(uint PreviousSignCount, uint SignCount, bool BackedUp, DateTimeOffset UsedAt);

/// <summary>Application persistence for WebAuthn credentials. Each mutation must be atomic.</summary>
/// <example><code>
/// static Task&lt;System.Collections.Immutable.ImmutableArray&lt;Passkey&gt;&gt; ListAsync(IPasskeyStore store, string id) =&gt;
///     store.ListAsync(id, "app.example");
/// </code></example>
public interface IPasskeyStore
{
    /// <summary>List oldest first, optionally filtering by relying party.</summary>
    Task<ImmutableArray<Passkey>> ListAsync(string userId, string? rpId = null, CancellationToken cancellationToken = default);
    /// <summary>Find a credential across all relying parties.</summary>
    Task<Passkey?> FindAsync(string credentialId, CancellationToken cancellationToken = default);
    /// <summary>Check global uniqueness and per-user capacity in the insertion transaction.</summary>
    Task<PasskeyAddResult> AddAsync(Passkey passkey, int limit, CancellationToken cancellationToken = default);
    /// <summary>Atomically update counter, backup state and usage time. Return false after removal or a counter mismatch.</summary>
    Task<bool> RecordUseAsync(string credentialId, PasskeyUse use, CancellationToken cancellationToken = default);
    /// <summary>Change a label only for the specified owner.</summary>
    Task<bool> RenameAsync(string userId, string credentialId, string name, CancellationToken cancellationToken = default);
    /// <summary>Delete only for the specified owner.</summary>
    Task<bool> RemoveAsync(string userId, string credentialId, CancellationToken cancellationToken = default);
}

/// <summary>Purpose of a single-use challenge.</summary>
/// <example><code>
/// static bool Enrolling(PasskeyChallenge item) =&gt; item.Ceremony == PasskeyCeremonyKind.Registration;
/// </code></example>
public enum PasskeyCeremonyKind
{
    /// <summary>Create a credential.</summary>
    Registration,
    /// <summary>Sign in with a credential.</summary>
    Authentication
}

/// <summary>Single-use WebAuthn challenge.</summary>
/// <param name="Challenge">Base64url browser challenge.</param>
/// <param name="Ceremony">Expected ceremony.</param>
/// <param name="RpId">Relying party domain.</param>
/// <param name="UserId">Bound subject, absent for discoverable sign-in.</param>
/// <param name="ExpiresAt">Exclusive expiry.</param>
/// <example><code>
/// static bool Enrolling(PasskeyChallenge item) =&gt; item.Ceremony == PasskeyCeremonyKind.Registration;
/// </code></example>
public sealed record PasskeyChallenge(string Challenge, PasskeyCeremonyKind Ceremony, string RpId, string? UserId, DateTimeOffset ExpiresAt);

/// <summary>Persistence for pending ceremonies.</summary>
/// <example><code>
/// static Task&lt;PasskeyChallenge?&gt; ClaimAsync(IPasskeyChallengeStore store, string id) =&gt; store.TakeAsync(id);
/// </code></example>
public interface IPasskeyChallengeStore
{
    /// <summary>Save a pending ceremony.</summary>
    Task PutAsync(string ceremonyId, PasskeyChallenge challenge, CancellationToken cancellationToken = default);
    /// <summary>Fetch and delete atomically. The verifier checks expiry.</summary>
    Task<PasskeyChallenge?> TakeAsync(string ceremonyId, CancellationToken cancellationToken = default);
}

/// <summary>In-process challenge storage for tests and local development.</summary>
/// <example><code>
/// static PasskeyServiceOptions ForTests() =&gt; new()
/// {
///     Challenges = new MemoryPasskeyChallengeStore(), Store = new MemoryPasskeyStore()
/// };
/// </code></example>
public sealed class MemoryPasskeyChallengeStore(TimeProvider? clock = null) : IPasskeyChallengeStore
{
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly Lock gate = new();
    private readonly Dictionary<string, PasskeyChallenge> entries = new(StringComparer.Ordinal);
    /// <inheritdoc/>
    public Task PutAsync(string ceremonyId, PasskeyChallenge challenge, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        lock (gate)
        {
            foreach (var item in entries) if (item.Value.ExpiresAt.ToUnixTimeMilliseconds() <= now.ToUnixTimeMilliseconds()) entries.Remove(item.Key);
            entries[ceremonyId] = challenge;
        }
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task<PasskeyChallenge?> TakeAsync(string ceremonyId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(entries.Remove(ceremonyId, out var value) ? value : null);
    }
}

/// <summary>In-process WebAuthn credential storage for tests and local development.</summary>
/// <example><code>
/// static PasskeyServiceOptions ForTests() =&gt; new()
/// {
///     Challenges = new MemoryPasskeyChallengeStore(), Store = new MemoryPasskeyStore()
/// };
/// </code></example>
public sealed class MemoryPasskeyStore : IPasskeyStore
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, Passkey> entries = new(StringComparer.Ordinal);
    /// <inheritdoc/>
    public Task<ImmutableArray<Passkey>> ListAsync(string userId, string? rpId = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(entries.Values.Where(p => p.UserId == userId && (rpId == null || p.RpId == rpId)).OrderBy(p => p.CreatedAt).ToImmutableArray());
    }
    /// <inheritdoc/>
    public Task<Passkey?> FindAsync(string credentialId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(entries.GetValueOrDefault(credentialId));
    }
    /// <inheritdoc/>
    public Task<PasskeyAddResult> AddAsync(Passkey passkey, int limit, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(passkey);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (entries.ContainsKey(passkey.CredentialId)) return Task.FromResult(PasskeyAddResult.Duplicate);
            if (entries.Values.Count(p => p.UserId == passkey.UserId) >= limit) return Task.FromResult(PasskeyAddResult.LimitReached);
            entries.Add(passkey.CredentialId, passkey);
            return Task.FromResult(PasskeyAddResult.Added);
        }
    }
    /// <inheritdoc/>
    public Task<bool> RecordUseAsync(string credentialId, PasskeyUse use, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(use);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!entries.TryGetValue(credentialId, out var p) || p.SignCount != use.PreviousSignCount) return Task.FromResult(false);
            entries[credentialId] = p with { SignCount = use.SignCount, BackedUp = use.BackedUp, LastUsedAt = use.UsedAt };
            return Task.FromResult(true);
        }
    }
    /// <inheritdoc/>
    public Task<bool> RenameAsync(string userId, string credentialId, string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!entries.TryGetValue(credentialId, out var p) || p.UserId != userId) return Task.FromResult(false);
            entries[credentialId] = p with { Name = name };
            return Task.FromResult(true);
        }
    }
    /// <inheritdoc/>
    public Task<bool> RemoveAsync(string userId, string credentialId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(entries.TryGetValue(credentialId, out var p) && p.UserId == userId && entries.Remove(credentialId));
    }
}
