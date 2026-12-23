using System.Collections.Immutable;

namespace Udibo.OAuth2.Identity;

/// <summary>Implement alongside IIdentityUserStore when migrating accounts. A native credential always takes precedence.</summary>
/// <example><code>
/// static async Task&lt;bool&gt; NeedsMigrationAsync(ILegacyCredentialStore store, string id) =&gt;
///     await store.GetLegacyCredentialAsync(id) is not null;
/// </code></example>
public interface ILegacyCredentialStore
{
    /// <summary>Load an imported hash, if present.</summary>
    Task<Secret?> GetLegacyCredentialAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>In one transaction require an absent native credential and the exact expected import, install the replacement and consume the import. Return false on conflict.</summary>
    Task<bool> UpgradeCredentialAsync(string userId, Secret expected, PasswordCredential replacement, CancellationToken cancellationToken = default);
    /// <summary>Finish idempotent cleanup of any secondary import data.</summary>
    Task ClearLegacyCredentialAsync(string userId, CancellationToken cancellationToken = default);
}

public sealed partial class IdentityServiceOptions<TUser>
{
    /// <summary>Try the first verifier recognizing a stored import. The user store must implement ILegacyCredentialStore.</summary>
    public ImmutableArray<ILegacyPasswordVerifier> LegacyVerifiers { get; init; } = [];
}

#pragma warning disable CA1031 // Untrusted application verifiers fail closed. Cleanup follows a successful credential check.
public sealed partial class LegacyPasswordVerifier
{
    /// <summary>Return the first verifier recognizing this record. Unavailable recognizers are skipped.</summary>
    public static ILegacyPasswordVerifier? Find(IEnumerable<ILegacyPasswordVerifier> verifiers, Secret encoded)
    {
        ArgumentNullException.ThrowIfNull(verifiers);
        ArgumentNullException.ThrowIfNull(encoded);
        foreach (var verifier in verifiers)
        {
            try { if (verifier.CanVerify(encoded)) return verifier; }
            catch (Exception) { continue; }
        }
        return null;
    }
    /// <summary>Check only the first matching verifier. Propagate saturation and cancellation separately from a password mismatch.</summary>
    public static async Task<bool> VerifyLegacyPasswordAsync(IEnumerable<ILegacyPasswordVerifier> verifiers, Secret password, Secret encoded, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        cancellationToken.ThrowIfCancellationRequested();
        return Find(verifiers, encoded) is { } verifier && await CheckAsync(verifier, password, encoded, cancellationToken).ConfigureAwait(false);
    }
    internal static async Task<bool> CheckAsync(ILegacyPasswordVerifier verifier, Secret password, Secret encoded, CancellationToken ct, Action<string>? report = null)
    {
        if (password.Expose().Length == 0 || encoded.Expose().Length == 0) return false;
        try { var valid = await verifier.VerifyAsync(password, encoded, ct).ConfigureAwait(false); ct.ThrowIfCancellationRequested(); return valid; }
        catch (PasswordNotCheckedException) { throw; }
        catch (Exception) when (!ct.IsCancellationRequested) { report?.Invoke("legacy verification"); return false; }
    }
}

public sealed partial class IdentityService<TUser>
{
    private async Task<bool?> MigrateAsync(string id, Secret password, Secret encoded, Func<Task> dummy, CancellationToken ct)
    {
        var verifier = LegacyPasswordVerifier.Find(options.LegacyVerifiers, encoded);
        bool? valid;
        try { valid = verifier is not null && await LegacyPasswordVerifier.CheckAsync(verifier, password, encoded, ct, Report).ConfigureAwait(false); }
        catch (PasswordNotCheckedException) { valid = null; }
        if (valid != true) { await dummy().ConfigureAwait(false); return valid; }
        var verifierId = verifier!.Id;
        var store = (ILegacyCredentialStore)options.Users;
        bool upgraded;
        try
        {
            var replacement = await options.Passwords.HashAsync(password, ct).ConfigureAwait(false);
            upgraded = await store.UpgradeCredentialAsync(id, encoded, replacement, ct).ConfigureAwait(false);
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Report("password upgrade"); return true; }
        if (!upgraded) return await MatchesAsync(id, password, ct).ConfigureAwait(false);
        try { await store.ClearLegacyCredentialAsync(id, ct).ConfigureAwait(false); }
        catch (Exception) when (!ct.IsCancellationRequested) { Report("import cleanup"); }
        await EmitAsync(new("password.upgraded", id) { VerifierId = verifierId }, ct).ConfigureAwait(false);
        return true;
    }
}
