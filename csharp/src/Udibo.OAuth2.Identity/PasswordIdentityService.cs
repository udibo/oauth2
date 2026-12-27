using System.Collections.Immutable;
using System.Security.Cryptography;

namespace Udibo.OAuth2.Identity;

/// <summary>Work factor recorded when a password was hashed.</summary>
/// <param name="Algorithm">Exact algorithm identifier.</param>
/// <param name="Iterations">Derivation cost.</param>
/// <example><code>
/// static int WorkFactor(PasswordHashParams parameters) =&gt; parameters.Iterations;
/// </code></example>
public sealed record PasswordHashParams(string Algorithm, int Iterations)
{
    /// <summary>Algorithm-specific settings. Store and compare the exact value.</summary>
    public string? Settings { get; init; }
}

/// <summary>Stored verifier and its derivation settings. Persist the hash explicitly in a protected credential store.</summary>
/// <example><code>
/// static Task&lt;PasswordCredential&gt; HashAsync(Secret password)
/// {
///     IPasswordHasher hasher = new PasswordIdentityService();
///     return hasher.HashAsync(password);
/// }
/// </code></example>
public sealed class PasswordCredential
{
    /// <summary>Digest protected against accidental disclosure.</summary>
    public required Secret Hash { get; init; }
    /// <summary>Salt text used as UTF-8 bytes.</summary>
    public required string Salt { get; init; }
    /// <summary>Absent only for credentials predating recorded work factors.</summary>
    public PasswordHashParams? Parameters { get; init; }
}

/// <summary>Application password hashing and migration policy.</summary>
/// <example><code>
/// static Task&lt;PasswordCredential&gt; HashAsync(Secret password)
/// {
///     IPasswordHasher hasher = new PasswordIdentityService();
///     return hasher.HashAsync(password);
/// }
/// </code></example>
public interface IPasswordHasher
{
    /// <summary>Hash with a fresh salt.</summary>
    Task<PasswordCredential> HashAsync(Secret password, CancellationToken cancellationToken = default);
    /// <summary>Verify at the stored work factor with a constant-time digest comparison. Return false for unverifiable credentials.</summary>
    Task<bool> VerifyAsync(Secret password, PasswordCredential credential, CancellationToken cancellationToken = default);
    /// <summary>Check whether successful verification should trigger an upgrade.</summary>
    bool NeedsRehash(PasswordCredential credential);
}

/// <summary>PBKDF2-HMAC-SHA-256 password service with equal two-derivation hash and verification budgets. Use one instance per policy and authenticate only trusted stored records.</summary>
/// <example><code>
/// static Task&lt;PasswordCredential&gt; HashAsync(Secret password)
/// {
///     IPasswordHasher hasher = new PasswordIdentityService();
///     return hasher.HashAsync(password);
/// }
/// </code></example>
public sealed class PasswordIdentityService : IPasswordHasher
{
    /// <summary>Create an Argon2id v19 writer and reader with a 32 MiB memory cost, two passes and one lane.</summary>
    public static IPasswordHasher Argon2id() => new Argon2idPasswordHasher();
    /// <summary>Read both native formats. By default write PBKDF2 and preserve Argon2id credentials. Explicitly request the reverse migration to replace them.</summary>
    public static IPasswordHasher Mixed(bool writeArgon2id = false, bool migrateFromArgon2id = false, int iterations = DefaultIterations)
    {
        if (writeArgon2id && migrateFromArgon2id) throw new ArgumentException("Conflicting migration directions", nameof(migrateFromArgon2id));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(iterations, 10_000_000);
        return new MixedPasswordHasher(writeArgon2id, migrateFromArgon2id, iterations);
    }
    private const string EqualizationSalt = "00000000000000000000000000000000";
    /// <summary>PBKDF2 cost for new credentials.</summary>
    public const int DefaultIterations = 600000;
    /// <summary>Cost of credentials created before work factors were stored.</summary>
    public const int LegacyIterations = 100000;
    /// <summary>Algorithm identifier in persisted records.</summary>
    public const string Algorithm = "pbkdf2-sha256";
    /// <summary>New credential work factor.</summary>
    public int Iterations { get; }
    /// <summary>Configure the work factor for new credentials. Existing hashes retain their recorded cost.</summary>
    public PasswordIdentityService(int iterations = DefaultIterations)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(iterations);
        Iterations = iterations;
    }
    /// <summary>Generate a random lowercase hexadecimal salt.</summary>
    public static string GenerateSalt(int length = 16)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        return Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(length));
    }
    private static readonly SemaphoreSlim Slots = new(Math.Max(1, Environment.ProcessorCount));
    internal static async Task<Secret> DeriveAsync(Secret password, string salt, int iterations, CancellationToken ct)
    {
        await Slots.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var result = await Task.Run(() => PasswordDerivation.Pbkdf2(password, salt, iterations), ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            return result;
        }
        finally { Slots.Release(); }
    }
    internal static int RemainingIterations(int currentIterations, int completedIterations)
    {
        if (completedIterations <= 0) return currentIterations;
        if (completedIterations > currentIterations) return 0;
        return currentIterations - completedIterations + 1;
    }
    private async Task SpendRemainingWorkAsync(Secret password, int completedIterations, CancellationToken cancellationToken)
    {
        var remainingIterations = RemainingIterations(Iterations, completedIterations);
        if (remainingIterations > 0) _ = await DeriveAsync(password, EqualizationSalt, remainingIterations, cancellationToken).ConfigureAwait(false);
    }
    /// <inheritdoc/>
    public async Task<PasswordCredential> HashAsync(Secret password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Expose().Length == 0) throw new IdentityException(IdentityErrorCode.WeakPassword);
        cancellationToken.ThrowIfCancellationRequested();
        var salt = GenerateSalt();
        var hash = await DeriveAsync(password, salt, Iterations, cancellationToken).ConfigureAwait(false);
        await SpendRemainingWorkAsync(password, Iterations, cancellationToken).ConfigureAwait(false);
        return new() { Hash = hash, Salt = salt, Parameters = new(Algorithm, Iterations) };
    }
    /// <inheritdoc/>
    public async Task<bool> VerifyAsync(Secret password, PasswordCredential credential, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(credential);
        cancellationToken.ThrowIfCancellationRequested();
        if (credential.Hash is null || credential.Salt is null || password.Expose().Length == 0) return false;
        if (credential.Parameters is { } p && (p.Algorithm != Algorithm || p.Settings != null || p.Iterations < 1 || p.Iterations > Math.Max(10_000_000, Iterations)))
        {
            await SpendRemainingWorkAsync(password, 0, cancellationToken).ConfigureAwait(false);
            return false;
        }
        var completedIterations = credential.Parameters?.Iterations ?? LegacyIterations;
        try
        {
            var computed = await DeriveAsync(password, credential.Salt, completedIterations, cancellationToken).ConfigureAwait(false);
            var verified = computed.Matches(credential.Hash);
            await SpendRemainingWorkAsync(password, completedIterations, cancellationToken).ConfigureAwait(false);
            return verified;
        }
        catch (System.Text.EncoderFallbackException)
        {
            await SpendRemainingWorkAsync(password, 0, cancellationToken).ConfigureAwait(false);
            return false;
        }
    }
    /// <inheritdoc/>
    public bool NeedsRehash(PasswordCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return credential.Parameters is { } p ? p.Algorithm != Algorithm || p.Iterations < Iterations : LegacyIterations < Iterations;
    }
}

/// <summary>All issues found by the configured password validators.</summary>
/// <example><code>
/// static Task&lt;PasswordPolicyResult&gt; CheckAsync(PasswordPolicy policy, Secret password) =&gt;
///     policy.CheckAsync(password);
/// </code></example>
public sealed class PasswordPolicyResult
{
    internal PasswordPolicyResult(ImmutableArray<string> issues) => Issues = issues;
    /// <summary>Whether the password satisfies every rule.</summary>
    public bool Ok => Issues.IsEmpty;
    /// <summary>Human-readable feedback. Validators must never echo credentials.</summary>
    public ImmutableArray<string> Issues { get; }
}

/// <summary>Length limits in UTF-16 code units and optional asynchronous validation callbacks.</summary>
/// <example><code>
/// static Task&lt;PasswordPolicyResult&gt; CheckAsync(PasswordPolicy policy, Secret password) =&gt;
///     policy.CheckAsync(password);
/// </code></example>
public sealed class PasswordPolicy
{
    /// <summary>Minimum allowed password length.</summary>
    public int MinLength { get; init; } = 8;
    /// <summary>Maximum allowed password length.</summary>
    public int MaxLength { get; init; } = 256;
    /// <summary>Return one issue or null from each validator.</summary>
    public ImmutableArray<Func<Secret, CancellationToken, Task<string?>>> Validators { get; init; } = [];
    /// <summary>Collect all issues. Application callback exceptions propagate unchanged.</summary>
    public async Task<PasswordPolicyResult> CheckAsync(Secret password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        cancellationToken.ThrowIfCancellationRequested();
        var issues = ImmutableArray.CreateBuilder<string>();
        if (password.Expose().Length < MinLength) issues.Add($"Password must be at least {MinLength} characters.");
        if (password.Expose().Length > MaxLength) issues.Add($"Password must be at most {MaxLength} characters.");
        foreach (var validate in Validators)
        {
            var issue = await validate(password, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (!string.IsNullOrEmpty(issue)) issues.Add(issue);
        }
        return new(issues.ToImmutable());
    }
    /// <summary>Refuse a failed check or validator failure with a typed identity exception.</summary>
    public async Task AssertAsync(Secret password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        try
        {
            var result = await CheckAsync(password, cancellationToken).ConfigureAwait(false);
            if (!result.Ok) throw new IdentityException(IdentityErrorCode.WeakPassword, message: string.Join(' ', result.Issues));
        }
        catch (IdentityException) { throw; }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) { throw new IdentityException(IdentityErrorCode.WeakPassword, message: "Password could not be validated.", innerException: error); }
    }
}
