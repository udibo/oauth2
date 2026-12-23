namespace Udibo.OAuth2.Identity;

// Milliseconds for durations in spec/identity.yaml.
internal static class IdentityDefaults
{
    internal const int FailedSignInFloorMs = 250;
    internal const int LockoutMaxAttempts = 10;
    internal const int LockoutDurationMs = 900000;
    internal const int LockoutStoreTtlMs = 86400000;
    internal const int LockoutStoreMaxEntries = 10000;
    internal const int RateLimit = 10;
    internal const int RateWindowMs = 900000;
    internal const int RateStoreMaxEntries = 10000;
    internal const int RecoveryCodeCount = 10;
    internal const int ExternalJwksTtlMs = 3600000;
    internal const int ExternalJwksRefetchIntervalMs = 30000;
    internal const int ProviderTextMaxChars = 200;
    internal const int ExternalProviderResponseBytes = 65536;
    internal const int ExternalProviderTimeoutMs = 10000;
}

/// <summary>Closed set of application-facing identity failures.</summary>
/// <example><code>
/// static bool Throttled(IdentityException error) =&gt; error.Code == IdentityErrorCode.RateLimited;
/// </code></example>
public enum IdentityErrorCode
{
    /// <summary>The identifier and secret do not match an account.</summary>
    InvalidCredentials,
    /// <summary>A presented link, token or code is not valid.</summary>
    InvalidToken,
    /// <summary>Too many attempts for this key; retry after the duration given.</summary>
    RateLimited,
    /// <summary>The password policy refused the new password.</summary>
    WeakPassword,
    /// <summary>Another account already uses this login or email.</summary>
    IdentifierTaken,
    /// <summary>The flow needs a verified email address and this account has none.</summary>
    EmailNotVerified,
    /// <summary>The account has no active second factor.</summary>
    MfaNotEnrolled,
    /// <summary>The account already has an active second factor.</summary>
    MfaAlreadyEnrolled,
    /// <summary>The account holds the most passkeys allowed.</summary>
    PasskeyLimitReached,
    /// <summary>The presented passkey is not registered to an account.</summary>
    PasskeyNotRegistered,
    /// <summary>The CAPTCHA verifier refused the request.</summary>
    CaptchaFailed,
    /// <summary>The request came from an origin the service does not accept.</summary>
    ForbiddenOrigin,
}

/// <summary>Identity failure with a stable wire name, HTTP status and optional retry delay. Only expose the code and delay.</summary>
/// <example><code>
/// static bool Throttled(IdentityException error) =&gt; error.Code == IdentityErrorCode.RateLimited;
/// </code></example>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032", Justification = "An identity error requires an explicit code and rate limits require a retry delay.")]
public sealed class IdentityException : Exception
{
    /// <summary>Construct an identity failure. Rate limiting requires a positive retry delay.</summary>
    public IdentityException(IdentityErrorCode code, TimeSpan? retryAfter = null, string? message = null, Exception? innerException = null)
        : base(message ?? Name(code), innerException)
    {
        if (!Enum.IsDefined(code)) throw new ArgumentOutOfRangeException(nameof(code));
        if (code == IdentityErrorCode.RateLimited ? retryAfter is null || retryAfter <= TimeSpan.Zero : retryAfter != null)
            throw new ArgumentException("Only rate limits take a positive retry delay.", nameof(retryAfter));
        Code = code;
        RetryAfter = retryAfter;
    }
    /// <summary>Machine-readable failure category.</summary>
    public IdentityErrorCode Code { get; }
    /// <summary>Delay before another attempt, present only for rate limits.</summary>
    public TimeSpan? RetryAfter { get; }
    /// <summary>Exact protocol error name.</summary>
    public string WireCode => Name(Code);
    /// <summary>HTTP response status.</summary>
    public int Status => StatusFor(Code);
    /// <summary>Look up the HTTP response status without constructing an exception.</summary>
    public static int StatusFor(IdentityErrorCode code) => code switch
    {
        IdentityErrorCode.InvalidCredentials => 401,
        IdentityErrorCode.InvalidToken => 400,
        IdentityErrorCode.RateLimited => 429,
        IdentityErrorCode.WeakPassword => 422,
        IdentityErrorCode.IdentifierTaken => 409,
        IdentityErrorCode.EmailNotVerified => 403,
        IdentityErrorCode.MfaNotEnrolled => 409,
        IdentityErrorCode.MfaAlreadyEnrolled => 409,
        IdentityErrorCode.PasskeyLimitReached => 409,
        IdentityErrorCode.PasskeyNotRegistered => 409,
        IdentityErrorCode.CaptchaFailed => 403,
        IdentityErrorCode.ForbiddenOrigin => 403,
        _ => throw new ArgumentOutOfRangeException(nameof(code))
    };

    /// <summary>Return the canonical name of a defined identity error.</summary>
    public static string Name(IdentityErrorCode code) => code switch
    {
        IdentityErrorCode.InvalidCredentials => "invalid_credentials",
        IdentityErrorCode.InvalidToken => "invalid_token",
        IdentityErrorCode.RateLimited => "rate_limited",
        IdentityErrorCode.WeakPassword => "weak_password",
        IdentityErrorCode.IdentifierTaken => "identifier_taken",
        IdentityErrorCode.EmailNotVerified => "email_not_verified",
        IdentityErrorCode.MfaNotEnrolled => "mfa_not_enrolled",
        IdentityErrorCode.MfaAlreadyEnrolled => "mfa_already_enrolled",
        IdentityErrorCode.PasskeyLimitReached => "passkey_limit_reached",
        IdentityErrorCode.PasskeyNotRegistered => "passkey_not_registered",
        IdentityErrorCode.CaptchaFailed => "captcha_failed",
        IdentityErrorCode.ForbiddenOrigin => "forbidden_origin",
        _ => throw new ArgumentOutOfRangeException(nameof(code))
    };
}
