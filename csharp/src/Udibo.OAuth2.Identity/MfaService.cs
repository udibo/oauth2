using System.Collections.Immutable;
using Microsoft.Extensions.Logging;
namespace Udibo.OAuth2.Identity;

/// <summary>Authenticator enrollment state.</summary>
/// <example><code>
/// static bool Active(MfaEnrollmentStatus value) =&gt; value == MfaEnrollmentStatus.Active;
/// </code></example>
public enum MfaEnrollmentStatus
{
    /// <summary>No credential.</summary>
    None,
    /// <summary>Waiting for proof of possession.</summary>
    Pending,
    /// <summary>Confirmed authenticator.</summary>
    Active
}
/// <summary>Accepted second factor.</summary>
/// <example><code>
/// static bool UsedRecovery(MfaMethod value) =&gt; value == MfaMethod.Recovery;
/// </code></example>
public enum MfaMethod
{
    /// <summary>Time-based authenticator code.</summary>
    Totp,
    /// <summary>Single-use recovery code.</summary>
    Recovery
}
/// <summary>Enrollment material to show only to the authenticated account owner.</summary>
/// <param name="Base32">Manual setup key.</param>
/// <param name="ProvisioningUri">Authenticator provisioning URI.</param>
/// <example><code>
/// static Secret ForLocalQrCode(MfaEnrollmentStart start) =&gt; start.ProvisioningUri;
/// </code></example>
public sealed record MfaEnrollmentStart(Secret Base32, Secret ProvisioningUri);

#pragma warning disable CA1034 // Qualify closed alternatives with the result type.
/// <summary>Result of confirming a pending TOTP credential.</summary>
/// <example><code>
/// static bool Activated(MfaEnrollmentConfirmation result) =&gt;
///     result is MfaEnrollmentConfirmation.Confirmed;
/// </code></example>
public abstract record MfaEnrollmentConfirmation
{
    private MfaEnrollmentConfirmation() { }
    /// <summary>The code did not confirm a pending credential.</summary>
    /// <example><code>
    /// static bool Refused(MfaEnrollmentConfirmation result) =&gt; result is MfaEnrollmentConfirmation.Refused;
    /// </code></example>
    public sealed record Refused : MfaEnrollmentConfirmation;
    /// <summary>Enrollment completed. Show the new recovery codes once.</summary>
    /// <param name="RecoveryCodes">Plaintext codes for offline storage.</param>
    /// <example><code>
    /// static bool Activated(MfaEnrollmentConfirmation result) =&gt;
    ///     result is MfaEnrollmentConfirmation.Confirmed;
    /// </code></example>
    public sealed record Confirmed(ImmutableArray<Secret> RecoveryCodes) : MfaEnrollmentConfirmation;
}
/// <summary>Second-factor result. Return a uniform refusal outside the trust boundary.</summary>
/// <example><code>
/// static bool Verified(MfaVerification result) =&gt;
///     result is MfaVerification.Totp or MfaVerification.Recovery;
/// </code></example>
public abstract record MfaVerification
{
    private MfaVerification() { }
    /// <summary>Valid authenticator code.</summary>
    /// <example><code>
    /// static bool Verified(MfaVerification result) =&gt;
    ///     result is MfaVerification.Totp or MfaVerification.Recovery;
    /// </code></example>
    public sealed record Totp : MfaVerification;
    /// <summary>Valid recovery code.</summary>
    /// <param name="RemainingRecoveryCodes">Estimated remaining count from the observed set.</param>
    /// <example><code>
    /// static bool Verified(MfaVerification result) =&gt;
    ///     result is MfaVerification.Totp or MfaVerification.Recovery;
    /// </code></example>
    public sealed record Recovery(int RemainingRecoveryCodes) : MfaVerification;
    /// <summary>Unrecognized credential.</summary>
    /// <example><code>
    /// static bool Rejected(MfaVerification result) =&gt;
    ///     result is MfaVerification.Invalid or MfaVerification.Replayed;
    /// </code></example>
    public sealed record Invalid : MfaVerification;
    /// <summary>The time step was already spent or the credential changed.</summary>
    /// <example><code>
    /// static bool Rejected(MfaVerification result) =&gt;
    ///     result is MfaVerification.Invalid or MfaVerification.Replayed;
    /// </code></example>
    public sealed record Replayed : MfaVerification;
}
#pragma warning restore CA1034
public sealed partial class IdentityEvent
{
    /// <summary>Factor accepted during MFA verification.</summary>
    public MfaMethod? Method { get; internal init; }
    /// <summary>Estimated unused recovery codes.</summary>
    public int? RemainingRecoveryCodes { get; internal init; }
}
/// <summary>Configuration shared by enrollment and verification.</summary>
/// <example><code>
/// static MfaService ForTests() =&gt; new(new MfaOptions { Store = new MemoryMfaStore() });
/// </code></example>
public sealed record MfaOptions
{
    /// <summary>Credential storage.</summary>
    public required IMfaStore Store { get; init; }
    /// <summary>Clock for authenticator codes and the default limiter.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Authenticator algorithm.</summary>
    public TotpAlgorithm Algorithm { get; init; } = TotpAlgorithm.Sha1;
    /// <summary>Authenticator code length.</summary>
    public int Digits { get; init; } = 6;
    /// <summary>Duration of each step.</summary>
    public int PeriodSeconds { get; init; } = 30;
    /// <summary>Steps accepted on either side of the current one.</summary>
    public int Windows { get; init; } = 1;
    /// <summary>Size of each new recovery set.</summary>
    public int RecoveryCodeCount { get; init; } = IdentityDefaults.RecoveryCodeCount;
    /// <summary>Shared attempt budget. Defaults to one in-memory limiter per service.</summary>
    public IRateLimiter? RateLimiter { get; init; }
    /// <summary>Observe throttling without blocking requests.</summary>
    public bool LogOnly { get; init; }
    /// <summary>Optional audit hook.</summary>
    public Func<IdentityEvent, CancellationToken, Task>? OnEventAsync { get; init; }
    /// <summary>Optional destination for diagnostic categories.</summary>
    public ILogger? Logger { get; init; }
}

/// <summary>Keep one service across calls. Require recent authentication before enrolling, disabling or replacing recovery codes.</summary>
/// <example>
/// <code run="true">
/// var mfa = new MfaService(new() { Store = new MemoryMfaStore() });
/// var setup = await mfa.StartEnrollmentAsync("user-7", "Blog", "alex@example.org");
/// if (await mfa.IsEnrolledAsync("user-7")) throw new InvalidOperationException();
/// </code>
/// </example>
public sealed class MfaService
{
    private readonly MfaOptions options;
    private readonly IMfaStore store;
    private readonly Totp totp;
    private readonly IRateLimiter limiter;
    private static readonly Action<ILogger, string, Exception?> Failure = LoggerMessage.Define<string>(LogLevel.Warning, new EventId(7, "MfaFailure"), "MFA operation failed during {Operation}");
    /// <summary>Validate settings and allocate the persistent attempt budget.</summary>
    public MfaService(MfaOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Store);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentOutOfRangeException.ThrowIfNegative(options.Windows);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.RecoveryCodeCount);
        this.options = options;
        store = options.Store;
        totp = new(options.Clock, options.Algorithm, options.Digits, options.PeriodSeconds);
        limiter = options.RateLimiter ?? new DefaultRateLimiter(new MemoryRateLimitStore(), options.Clock);
    }
#pragma warning disable CA1031 // Audit and reset failures cannot undo a committed operation.
    private void Report(string operation)
    {
        try { if (options.Logger is { } logger) Failure(logger, operation, null); } catch (Exception) { }
    }
    private async Task EmitAsync(IdentityEvent e, CancellationToken ct)
    {
        if (options.OnEventAsync == null) return;
        try { await options.OnEventAsync(e, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { Report("audit"); }
    }
    private async Task ThrottleAsync(string userId, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        RateLimitResult result;
        try { result = await limiter.CheckAsync("mfa:verify:" + userId, ct).ConfigureAwait(false) ?? throw new InvalidOperationException(); }
        catch (IdentityException) { throw; }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            if (!options.LogOnly) throw new IdentityException(IdentityErrorCode.RateLimited, TimeSpan.FromSeconds(1), innerException: ex);
            Report("throttle");
            return;
        }
        if (result.Allowed) return;
        await EmitAsync(new("mfa.verify.rate_limited", userId) { Enforced = !options.LogOnly, RetryAfter = result.RetryAfter }, ct).ConfigureAwait(false);
        if (!options.LogOnly) throw new IdentityException(IdentityErrorCode.RateLimited, result.RetryAfter);
    }
    private async Task ResetAsync(string userId, CancellationToken ct)
    {
        try { await limiter.ResetAsync("mfa:verify:" + userId, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { Report("reset"); }
    }
#pragma warning restore CA1031
    private static Secret? Usable(Secret? value) => value?.Expose().Length > 0 ? value : null;
    private async Task<Secret?> PendingAsync(string userId, CancellationToken ct)
    {
        var row = await store.GetTotpAsync(userId, ct).ConfigureAwait(false);
        if (Usable(row?.SecretBase32) is not null) throw new IdentityException(IdentityErrorCode.MfaAlreadyEnrolled);
        return Usable(row?.PendingSecretBase32);
    }
    /// <summary>Create a pending key for an account without an active authenticator.</summary>
    public async Task<MfaEnrollmentStart> StartEnrollmentAsync(string userId, string issuer, string accountName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        await PendingAsync(userId, cancellationToken).ConfigureAwait(false);
        var key = Totp.GenerateSecret();
        var uri = totp.BuildEnrollmentUri(key, issuer, accountName);
        await store.SetPendingTotpAsync(userId, key, cancellationToken).ConfigureAwait(false);
        return new(key, uri);
    }
    /// <summary>Verify the pending code, spend its step and issue recovery codes.</summary>
    public async Task<MfaEnrollmentConfirmation> ConfirmEnrollmentAsync(string userId, Secret code, CancellationToken cancellationToken = default)
    {
        var ct = cancellationToken;
        await ThrottleAsync(userId, ct).ConfigureAwait(false);
        var pending = await PendingAsync(userId, ct).ConfigureAwait(false);
        if (pending is null || totp.Verify(pending, code, options.Windows) is not long step) return new MfaEnrollmentConfirmation.Refused();
        var codes = RecoveryCodes.Generate(options.RecoveryCodeCount);
        if (!await store.ActivateTotpAsync(userId, pending, step, codes.Hashes, ct).ConfigureAwait(false)) return new MfaEnrollmentConfirmation.Refused();
        await ResetAsync(userId, ct).ConfigureAwait(false);
        await EmitAsync(new("mfa.enrollment.confirmed", userId), ct).ConfigureAwait(false);
        return new MfaEnrollmentConfirmation.Confirmed(codes.Codes);
    }
    /// <summary>Check and spend one code. When method is omitted try TOTP first.</summary>
    public async Task<MfaVerification> VerifyAsync(string userId, Secret code, MfaMethod? method = null, CancellationToken cancellationToken = default)
    {
        var ct = cancellationToken;
        if (method.HasValue && !Enum.IsDefined(method.Value)) throw new ArgumentOutOfRangeException(nameof(method));
        await ThrottleAsync(userId, ct).ConfigureAwait(false);
        var key = Usable((await store.GetTotpAsync(userId, ct).ConfigureAwait(false))?.SecretBase32);
        if (key is not null && method != MfaMethod.Recovery && totp.Verify(key, code, options.Windows) is long step)
        {
            if (!await store.AdvanceLastStepAsync(userId, key, step, ct).ConfigureAwait(false))
            {
                await EmitAsync(new("mfa.verify.failed", userId) { Reason = "replayed" }, ct).ConfigureAwait(false);
                return new MfaVerification.Replayed();
            }
            await ResetAsync(userId, ct).ConfigureAwait(false);
            await EmitAsync(new("mfa.verify.succeeded", userId) { Method = MfaMethod.Totp }, ct).ConfigureAwait(false);
            return new MfaVerification.Totp();
        }
        if (key is not null && method != MfaMethod.Totp && RecoveryCodes.Normalize(code).Expose().Length == RecoveryCodes.Length)
        {
            var hash = RecoveryCodes.Hash(code);
            var hashes = await store.GetRecoveryHashesAsync(userId, ct).ConfigureAwait(false);
            if (await store.ConsumeRecoveryHashAsync(userId, hash, ct).ConfigureAwait(false))
            {
                var count = hashes.Count(candidate => candidate != hash);
                await ResetAsync(userId, ct).ConfigureAwait(false);
                await EmitAsync(new("mfa.verify.succeeded", userId) { Method = MfaMethod.Recovery, RemainingRecoveryCodes = count }, ct).ConfigureAwait(false);
                return new MfaVerification.Recovery(count);
            }
        }
        await EmitAsync(new("mfa.verify.failed", userId) { Reason = "invalid" }, ct).ConfigureAwait(false);
        return new MfaVerification.Invalid();
    }
    /// <summary>Read the current state without disclosing the credential.</summary>
    public async Task<MfaEnrollmentStatus> EnrollmentStatusAsync(string userId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        var row = await store.GetTotpAsync(userId, cancellationToken).ConfigureAwait(false);
        return Usable(row?.SecretBase32) is not null ? MfaEnrollmentStatus.Active : Usable(row?.PendingSecretBase32) is not null ? MfaEnrollmentStatus.Pending : MfaEnrollmentStatus.None;
    }
    /// <summary>Whether the account has an active authenticator.</summary>
    public async Task<bool> IsEnrolledAsync(string userId, CancellationToken cancellationToken = default) => await EnrollmentStatusAsync(userId, cancellationToken).ConfigureAwait(false) == MfaEnrollmentStatus.Active;
    /// <summary>Remove recovery codes and the authenticator.</summary>
    public async Task DisableAsync(string userId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        await store.ClearTotpAsync(userId, cancellationToken).ConfigureAwait(false);
        await EmitAsync(new("mfa.disabled", userId), cancellationToken).ConfigureAwait(false);
    }
    /// <summary>Invalidate every previous recovery code and return the new set once.</summary>
    public async Task<ImmutableArray<Secret>> RegenerateRecoveryCodesAsync(string userId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        var key = Usable((await store.GetTotpAsync(userId, cancellationToken).ConfigureAwait(false))?.SecretBase32) ?? throw new IdentityException(IdentityErrorCode.MfaNotEnrolled);
        var codes = RecoveryCodes.Generate(options.RecoveryCodeCount);
        if (!await store.SetRecoveryHashesAsync(userId, codes.Hashes, key, cancellationToken).ConfigureAwait(false)) throw new IdentityException(IdentityErrorCode.MfaNotEnrolled);
        await EmitAsync(new("mfa.recovery_codes.regenerated", userId), cancellationToken).ConfigureAwait(false);
        return codes.Codes;
    }
}
