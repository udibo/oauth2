using System.Collections.Immutable;
namespace Udibo.OAuth2.Identity;

/// <summary>Snapshot of an account's authenticator state.</summary>
/// <param name="SecretBase32">Active key, if enrolled.</param>
/// <param name="LastStep">Highest accepted time step.</param>
/// <param name="PendingSecretBase32">Key awaiting confirmation.</param>
/// <example><code>
/// static Task&lt;MfaTotpRecord?&gt; LookupAsync(IMfaStore store, string userId) =&gt; store.GetTotpAsync(userId);
/// </code></example>
public sealed record MfaTotpRecord(Secret? SecretBase32 = null, long? LastStep = null, Secret? PendingSecretBase32 = null);

/// <summary>Each write must be atomic across all callers, including separate application instances.</summary>
/// <example><code>
/// static Task&lt;MfaTotpRecord?&gt; LookupAsync(IMfaStore store, string userId) =&gt; store.GetTotpAsync(userId);
/// </code></example>
public interface IMfaStore
{
    /// <summary>Read a detached credential snapshot.</summary>
    Task<MfaTotpRecord?> GetTotpAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Replace the pending key while preserving any active credential.</summary>
    Task SetPendingTotpAsync(string userId, Secret secretBase32, CancellationToken cancellationToken = default);
    /// <summary>Promote only the matching pending key and spend the confirmation step and install the recovery hashes in one transaction.</summary>
    Task<bool> ActivateTotpAsync(string userId, Secret secretBase32, long lastStep, ImmutableArray<string> recoveryHashes, CancellationToken cancellationToken = default);
    /// <summary>Remove active and pending credentials and recovery hashes together.</summary>
    Task ClearTotpAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Claim a strictly higher step for the credential that was verified.</summary>
    Task<bool> AdvanceLastStepAsync(string userId, Secret secretBase32, long timeStep, CancellationToken cancellationToken = default);
    /// <summary>Read unused recovery digests.</summary>
    Task<ImmutableArray<string>> GetRecoveryHashesAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Replace recovery digests only if the expected active key still matches when supplied.</summary>
    Task<bool> SetRecoveryHashesAsync(string userId, ImmutableArray<string> hashes, Secret? expectedKey = null, CancellationToken cancellationToken = default);
    /// <summary>Burn an unused recovery digest, returning true once.</summary>
    Task<bool> ConsumeRecoveryHashAsync(string userId, string hash, CancellationToken cancellationToken = default);
}

/// <summary>In-process authenticator and recovery storage for testing.</summary>
/// <example><code>
/// static MfaService ForTests() =&gt; new(new MfaOptions { Store = new MemoryMfaStore() });
/// </code></example>
public sealed class MemoryMfaStore : IMfaStore
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, MfaTotpRecord> records = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ImmutableArray<string>> recovery = new(StringComparer.Ordinal);
    /// <inheritdoc/>
    public Task<MfaTotpRecord?> GetTotpAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(records.GetValueOrDefault(userId));
    }
    /// <inheritdoc/>
    public Task SetPendingTotpAsync(string userId, Secret secretBase32, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(secretBase32);
        ArgumentException.ThrowIfNullOrEmpty(secretBase32.Expose());
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) records[userId] = (records.GetValueOrDefault(userId) ?? new()) with { PendingSecretBase32 = secretBase32 };
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task<bool> ActivateTotpAsync(string userId, Secret secretBase32, long lastStep, ImmutableArray<string> recoveryHashes, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (records.GetValueOrDefault(userId)?.PendingSecretBase32 is not { } pending || !pending.Matches(secretBase32)) return Task.FromResult(false);
            records[userId] = new(pending, lastStep);
            recovery[userId] = recoveryHashes;
            return Task.FromResult(true);
        }
    }
    /// <inheritdoc/>
    public Task ClearTotpAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) { records.Remove(userId); recovery.Remove(userId); }
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task<bool> AdvanceLastStepAsync(string userId, Secret secretBase32, long timeStep, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!records.TryGetValue(userId, out var row) || row.SecretBase32?.Matches(secretBase32) != true || timeStep <= (row.LastStep ?? -1)) return Task.FromResult(false);
            records[userId] = row with { LastStep = timeStep };
            return Task.FromResult(true);
        }
    }
    /// <inheritdoc/>
    public Task<ImmutableArray<string>> GetRecoveryHashesAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(recovery.GetValueOrDefault(userId, ImmutableArray<string>.Empty));
    }
    /// <inheritdoc/>
    public Task<bool> SetRecoveryHashesAsync(string userId, ImmutableArray<string> hashes, Secret? expectedKey = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (expectedKey is not null && records.GetValueOrDefault(userId)?.SecretBase32?.Matches(expectedKey) != true) return Task.FromResult(false);
            recovery[userId] = hashes;
            return Task.FromResult(true);
        }
    }
    /// <inheritdoc/>
    public Task<bool> ConsumeRecoveryHashAsync(string userId, string hash, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (string.IsNullOrEmpty(hash) || !recovery.TryGetValue(userId, out var hashes) || !hashes.Contains(hash, StringComparer.Ordinal)) return Task.FromResult(false);
            recovery[userId] = hashes.RemoveAll(candidate => candidate == hash);
            return Task.FromResult(true);
        }
    }
}
