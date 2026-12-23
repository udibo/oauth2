using System.Diagnostics;
using Microsoft.Extensions.Logging;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Identity;

// Application hooks may throw arbitrary exceptions. Isolate audit and provisioning failures,
// preserve caller cancellation and leave authenticated password upgrades best effort.
#pragma warning disable CA1031

/// <summary>Persistence operations for password sign-in. Enforce identifier uniqueness atomically across all lookup keys.</summary>
/// <example><code>
/// static Task&lt;IUser?&gt; LookupAsync(IIdentityUserStore&lt;IUser&gt; users, string email) =&gt;
///     users.FindByEmailAsync(email);
/// </code></example>
public interface IIdentityUserStore<TUser> where TUser : class, IUser
{
    /// <summary>Insert an account or throw IdentifierTaken on conflict.</summary>
    Task<TUser> CreateAsync(JsonObject profile, PasswordCredential credential, CancellationToken cancellationToken = default);
    /// <summary>Look up the unique owner of a canonical identifier.</summary>
    Task<TUser?> FindByIdentifierAsync(string identifier, CancellationToken cancellationToken = default);
    /// <summary>Resolve a unique email address.</summary>
    Task<TUser?> FindByEmailAsync(string email, CancellationToken cancellationToken = default);
    /// <summary>Read the current email from storage, even for an older user snapshot. Return null if absent.</summary>
    Task<string?> EmailOfAsync(TUser user, CancellationToken cancellationToken = default);
    /// <summary>Idempotently set the verified flag only if the current address matches the issued address, when supplied.</summary>
    Task MarkEmailVerifiedAsync(string userId, string? email = null, CancellationToken cancellationToken = default);
    /// <summary>Set a native credential without revoking sessions. Use ResetCredentialAsync for recovery.</summary>
    Task SetCredentialAsync(string userId, PasswordCredential credential, CancellationToken cancellationToken = default);
    /// <summary>Atomically install the new credential, clear imports and revoke all sessions of this user. Return the number revoked. On failure leave all state unchanged.</summary>
    Task<int> ResetCredentialAsync(string userId, PasswordCredential credential, CancellationToken cancellationToken = default);
    /// <summary>Load the native credential if present. After a lost replacement, read the winning credential from the authoritative store.</summary>
    Task<PasswordCredential?> GetCredentialAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Atomically replace only if the hash, salt and parameters still match the observed credential. A null expectation requires absence.</summary>
    Task<bool> ReplaceCredentialAsync(string userId, PasswordCredential? expected, PasswordCredential replacement, CancellationToken cancellationToken = default);
}

/// <summary>A resolver could not check a password, for example because its concurrency limit was reached.</summary>
/// <example><code>
/// static void RequireCheck(bool checkedPassword)
/// {
///     if (!checkedPassword) throw new PasswordNotCheckedException();
/// }
/// </code></example>
public sealed class PasswordNotCheckedException : Exception
{
    /// <summary>Signal a refusal without a password decision.</summary>
    public PasswordNotCheckedException() { }
    /// <summary>Describe why the password could not be checked.</summary>
    public PasswordNotCheckedException(string message) : base(message) { }
    /// <summary>Preserve the underlying cause.</summary>
    public PasswordNotCheckedException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>Identity audit notification. The identifier may contain personal information.</summary>
public sealed partial class IdentityEvent
{
    internal IdentityEvent(string type, string? userId = null, string? identifier = null)
        => (Type, UserId, Identifier) = (type, userId, identifier);
    /// <summary>Stable event name.</summary>
    public string Type { get; }
    /// <summary>Account affected, when known.</summary>
    public string? UserId { get; }
    /// <summary>Canonical login supplied by the caller.</summary>
    public string? Identifier { get; }
    /// <summary>Label of the verifier that upgraded a credential.</summary>
    public string? VerifierId { get; internal init; }
    /// <summary>Failure classification for the audit sink only.</summary>
    public string? Reason { get; internal init; }
    /// <summary>Whether protection was enforced.</summary>
    public bool? Enforced { get; internal init; }
    /// <summary>Attempt count at lockout.</summary>
    public int? Failures { get; internal init; }
    /// <summary>Lockout deadline.</summary>
    public DateTimeOffset? LockedUntil { get; internal init; }
    /// <summary>Time until the next admitted request.</summary>
    public TimeSpan? RetryAfter { get; internal init; }
}

/// <summary>Dependencies and protections for identity operations. Share the service across requests.</summary>
public sealed partial class IdentityServiceOptions<TUser> where TUser : class, IUser
{
    /// <summary>Account database.</summary>
    public required IIdentityUserStore<TUser> Users { get; init; }
    /// <summary>Hasher for native credentials.</summary>
    public IPasswordHasher Passwords { get; init; } = new PasswordIdentityService();
    /// <summary>Checks for newly chosen passwords.</summary>
    public PasswordPolicy PasswordPolicy { get; init; } = new();
    /// <summary>Per-account lockout policy.</summary>
    public IAccountLockout? Lockout { get; init; }
    /// <summary>Per-identifier sign-in throttle.</summary>
    public IRateLimiter? SignInLimiter { get; init; }
    /// <summary>Observe lockout and rate limits without enforcing them. Use only for staged rollout.</summary>
    public bool LogOnly { get; init; }
    /// <summary>Optional application canonicalization after trimming.</summary>
    public Func<string, string>? NormalizeIdentifier { get; init; }
    /// <summary>Provision an unknown account. Its identifier and password must subsequently match the local store.</summary>
    public Func<string, Secret, CancellationToken, Task<TUser?>>? ResolveUnknownIdentifierAsync { get; init; }
    /// <summary>Receive best-effort audit notifications.</summary>
    public Func<IdentityEvent, CancellationToken, Task>? OnEventAsync { get; init; }
    /// <summary>Receive diagnostic categories without identifiers, credentials or exception messages.</summary>
    public ILogger? Logger { get; init; }
    /// <summary>Wall clock for expiring credentials.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Minimum elapsed time before a credential refusal, including invalid sign-in code checks. Tune above the slowest refusal in production.</summary>
    public TimeSpan FailedSignInFloor { get; init; } = TimeSpan.FromMilliseconds(IdentityDefaults.FailedSignInFloorMs);
    /// <summary>Override the delay for deterministic testing.</summary>
    public Func<TimeSpan, CancellationToken, Task>? DelayAsync { get; init; }
}

/// <summary>Local account creation and authentication. Share a configured instance across requests.</summary>
public sealed partial class IdentityService<TUser> where TUser : class, IUser
{
    private readonly IdentityServiceOptions<TUser> options;
    private static readonly Action<ILogger, string, Exception?> HookFailure = LoggerMessage.Define<string>(LogLevel.Warning, new EventId(5, "IdentityHookFailure"), "Identity operation failed during {Operation}");
    private void Report(string operation)
    {
        try { if (options.Logger is { } logger) HookFailure(logger, operation, null); }
        catch (Exception) { /* A diagnostic sink must not change an authentication decision. */ }
    }
    /// <summary>Validate and retain immutable service configuration.</summary>
    public IdentityService(IdentityServiceOptions<TUser> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Users);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentNullException.ThrowIfNull(options.Passwords);
        ArgumentNullException.ThrowIfNull(options.PasswordPolicy);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.FailedSignInFloor, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(options.FailedSignInFloor, TimeSpan.FromMilliseconds(uint.MaxValue - 1));
        if (options.LegacyVerifiers.IsDefault || (!options.LegacyVerifiers.IsEmpty && options.Users is not ILegacyCredentialStore) ||
            options.LegacyVerifiers.Any(v => v is null || string.IsNullOrWhiteSpace(v.Id)))
            throw new ArgumentException("Configure named legacy verifiers with an ILegacyCredentialStore.", nameof(options));
        if (options.Codes?.HasLimiter == true) throw new ArgumentException("Configure SignInCodeLimiter on the identity service and omit the standalone email code limiter.", nameof(options));
        if ((options.Codes is null) != (options.SendCodeAsync is null)) throw new ArgumentException("Set Codes and SendCodeAsync together.", nameof(options));
        this.options = options;
        mailLimiter = options.MailLimiter ?? new DefaultRateLimiter(new MemoryRateLimitStore(), options.Clock);
        options.Mail?.Validate();
    }

    private async Task EmitAsync(IdentityEvent notification, CancellationToken ct)
    {
        if (options.OnEventAsync is null) return;
        try { await options.OnEventAsync(notification, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { Report("event delivery"); }
    }

    /// <summary>Create a local account after checking the password policy.</summary>
    public async Task<TUser> SignUpAsync(JsonObject profile, Secret password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(password);
        if (password.Expose().Length == 0) throw new IdentityException(IdentityErrorCode.WeakPassword);
        await options.PasswordPolicy.AssertAsync(password, cancellationToken).ConfigureAwait(false);
        var credential = await options.Passwords.HashAsync(password, cancellationToken).ConfigureAwait(false);
        var user = await options.Users.CreateAsync(profile, credential, cancellationToken).ConfigureAwait(false);
        ArgumentException.ThrowIfNullOrEmpty(user.Id);
        await EmitAsync(new("sign_up", user.Id), cancellationToken).ConfigureAwait(false);
        return user;
    }

    private string Canonical(string input)
    {
        var trimmed = Identifiers.Classify(input).Value;
        return options.NormalizeIdentifier is null ? trimmed : Identifiers.Classify(options.NormalizeIdentifier(trimmed)).Value;
    }
    private string Key(string canonical) => "signin:" + (options.NormalizeIdentifier is null ? Identifiers.FoldEmail(canonical) : canonical);

    /// <summary>Clear the per-identifier throttle after independent proof of ownership.</summary>
    public Task ResetSignInThrottleAsync(string identifier, CancellationToken cancellationToken = default)
        => options.SignInLimiter?.ResetAsync(Key(Canonical(identifier)), cancellationToken) ?? Task.CompletedTask;

    /// <summary>Return the authenticated account, null for a refusal, or a rate-limit exception when throttled.</summary>
    public async Task<TUser?> SignInAsync(string identifier, Secret password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        cancellationToken.ThrowIfCancellationRequested();
        var ct = cancellationToken;
        long start = Stopwatch.GetTimestamp();
        var name = Canonical(identifier);
        if (options.SignInLimiter is { } limiter)
        {
            RateLimitResult? limit = null;
            try { limit = await limiter.CheckAsync(Key(name), ct).ConfigureAwait(false) ?? throw new InvalidOperationException(); }
            catch (IdentityException) { throw; }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                if (!options.LogOnly) throw new IdentityException(IdentityErrorCode.RateLimited, TimeSpan.FromSeconds(1), innerException: e);
                Report("rate check");
            }
            if (limit is { Allowed: false })
            {
                await EmitAsync(new("sign_in.rate_limited", identifier: name) { RetryAfter = limit.RetryAfter, Enforced = !options.LogOnly }, ct).ConfigureAwait(false);
                if (!options.LogOnly) throw new IdentityException(IdentityErrorCode.RateLimited, limit.RetryAfter);
            }
        }

        var user = name.Length == 0 ? null : await options.Users.FindByIdentifierAsync(name, ct).ConfigureAwait(false);
        bool resolved = user is null;
        if (resolved)
        {
            var result = await ResolveAsync(name, password, ct).ConfigureAwait(false);
            user = result.User;
            if (user is null) return await RejectAsync(result.Reason, true).ConfigureAwait(false);
        }
        ArgumentException.ThrowIfNullOrEmpty(user!.Id);
        var protection = options.Lockout;
        bool locked = protection != null && (await protection.StatusAsync(user.Id, ct).ConfigureAwait(false)).Locked;
        if (locked)
        {
            await ReportAsync().ConfigureAwait(false);
            if (!options.LogOnly) return await RejectAsync(null, true).ConfigureAwait(false);
        }
        if (!resolved)
        {
            var credential = await options.Users.GetCredentialAsync(user.Id, ct).ConfigureAwait(false);
            var legacy = credential is null && !options.LegacyVerifiers.IsEmpty ?
                await ((ILegacyCredentialStore)options.Users).GetLegacyCredentialAsync(user.Id, ct).ConfigureAwait(false) : null;
            if (credential is null && (legacy is null || legacy.Expose().Length == 0)) return await RejectAsync("no_password", true).ConfigureAwait(false);
            var reservation = protection is null ? null : await protection.ReserveAttemptAsync(user.Id, ct).ConfigureAwait(false) ?? throw new InvalidOperationException();
            if (reservation is { Locked: true, JustLocked: false })
            {
                if (!locked) await ReportAsync().ConfigureAwait(false);
                if (!options.LogOnly)
                {
                    await protection!.ReleaseAttemptAsync(user.Id, ct).ConfigureAwait(false);
                    return await RejectAsync(null, true).ConfigureAwait(false);
                }
            }
            bool? valid;
            try
            {
                valid = credential is null ? await MigrateAsync(user.Id, password, legacy!, DummyAsync, ct).ConfigureAwait(false)
                    : await VerifyAsync(user.Id, password, credential, ct).ConfigureAwait(false);

            }
            catch
            {
                await AnnounceAsync().ConfigureAwait(false);
                throw;
            }
            if (valid is null)
            {
                await EmitAsync(new("sign_in.failed", user.Id, name) { Reason = "not_checked" }, ct).ConfigureAwait(false);
                if (protection != null)
                {
                    bool released;
                    try { released = await protection.ReleaseAttemptAsync(user.Id, ct).ConfigureAwait(false); }
                    catch { await AnnounceAsync().ConfigureAwait(false); throw; }
                    if (!released) await AnnounceAsync().ConfigureAwait(false);
                    else if (reservation!.JustLocked)
                    {
                        var current = await protection.StatusAsync(user.Id, ct).ConfigureAwait(false);
                        if (current.Locked) await EmitAsync(new("lockout", user.Id, name) { Failures = current.Failures, LockedUntil = current.LockedUntil, Enforced = !options.LogOnly }, ct).ConfigureAwait(false);
                    }
                }
                return await RejectAsync(null, false).ConfigureAwait(false);
            }
            if (!valid.Value)
            {
                await EmitAsync(new("sign_in.failed", user.Id, name) { Reason = "wrong_password" }, ct).ConfigureAwait(false);
                await AnnounceAsync().ConfigureAwait(false);
                return await RejectAsync(null, false).ConfigureAwait(false);
            }

            Task AnnounceAsync() => reservation is { JustLocked: true }
              ? EmitAsync(new("lockout", user.Id, name) { Failures = reservation.Failures, LockedUntil = reservation.LockedUntil, Enforced = !options.LogOnly }, ct) : Task.CompletedTask;
        }
        if (options.SignInLimiter is { } throttle) await throttle.ResetAsync(Key(name), ct).ConfigureAwait(false);
        if (protection != null) await protection.ResetAsync(user.Id, ct).ConfigureAwait(false);
        await EmitAsync(new("sign_in.succeeded", user.Id, name), ct).ConfigureAwait(false);
        return user;

        Task DummyAsync() => options.Passwords.HashAsync(password.Expose().Length == 0 ? new Secret("dummy") : password, ct);
        Task ReportAsync() => EmitAsync(new("sign_in.locked", user.Id, name) { Enforced = !options.LogOnly }, ct);
        async Task<TUser?> RejectAsync(string? reason, bool dummy)
        {
            if (dummy) await DummyAsync().ConfigureAwait(false);
            if (reason != null) await EmitAsync(new("sign_in.failed", user?.Id, name) { Reason = reason }, ct).ConfigureAwait(false);
            await HoldAsync(start, ct).ConfigureAwait(false);
            return null;
        }
    }

    private async Task<(TUser? User, string Reason)> ResolveAsync(string name, Secret password, CancellationToken ct)
    {
        const string unknown = "unknown_identifier";
        if (options.ResolveUnknownIdentifierAsync is null || name.Length == 0 || password.Expose().Length == 0) return (null, unknown);
        TUser? resolved;
        try { resolved = await options.ResolveUnknownIdentifierAsync(name, password, ct).ConfigureAwait(false); }
        catch (PasswordNotCheckedException) { return (null, "not_checked"); }
        catch (Exception) when (!ct.IsCancellationRequested) { Report("account resolution"); return (null, unknown); }
        if (resolved is null) return (null, unknown);
        var found = await options.Users.FindByIdentifierAsync(name, ct).ConfigureAwait(false);
        if (found != null && found.Id == resolved.Id && await MatchesAsync(found.Id, password, ct).ConfigureAwait(false)) return (found, unknown);
        return (null, unknown);
    }

    private async Task<bool> MatchesAsync(string id, Secret password, CancellationToken ct) =>
        await options.Users.GetCredentialAsync(id, ct).ConfigureAwait(false) is { } current &&
        await options.Passwords.VerifyAsync(password, current, ct).ConfigureAwait(false);

    private async Task<bool> VerifyAsync(string id, Secret password, PasswordCredential credential, CancellationToken ct)
    {
        if (password.Expose().Length == 0)
        {
            _ = await options.Passwords.HashAsync(new Secret("dummy"), ct).ConfigureAwait(false);
            return false;
        }
        if (!await options.Passwords.VerifyAsync(password, credential, ct).ConfigureAwait(false)) return false;
        if (!options.Passwords.NeedsRehash(credential)) return true;
        try
        {
            var replacement = await options.Passwords.HashAsync(password, ct).ConfigureAwait(false);
            if (await options.Users.ReplaceCredentialAsync(id, credential, replacement, ct).ConfigureAwait(false)) return true;
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Report("password rehash"); return true; }
        return await MatchesAsync(id, password, ct).ConfigureAwait(false);
    }
}
