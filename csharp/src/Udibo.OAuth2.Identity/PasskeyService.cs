#pragma warning disable CA1008, CA1034 // COSE defines no algorithm zero. Nested sealed cases keep the result hierarchy closed.
using System.Buffers.Text;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
namespace Udibo.OAuth2.Identity;

/// <summary>Supported COSE signature algorithms.</summary>
/// <example><code>
/// static PasskeyAlgorithm Preferred() =&gt; PasskeyAlgorithm.ES256;
/// </code></example>
public enum PasskeyAlgorithm
{
    /// <summary>Ed25519.</summary>
    EdDSA = -8,
    /// <summary>P-256 with SHA-256.</summary>
    ES256 = -7,
    /// <summary>RSA PKCS#1 v1.5 with SHA-256.</summary>
    RS256 = -257,
    /// <summary>ML-DSA-44.</summary>
    MLDsa44 = -48,
    /// <summary>ML-DSA-65.</summary>
    MLDsa65 = -49,
    /// <summary>ML-DSA-87.</summary>
    MLDsa87 = -50
}

/// <summary>Trusted WebAuthn domain and browser origins.</summary>
/// <example><code>
/// static PasskeyRelyingParty Site() =&gt; new("app.example", "Notes", ["https://app.example"]);
/// </code></example>
public sealed class PasskeyRelyingParty
{
    /// <summary>Validate all serialized origins before accepting ceremonies.</summary>
    public PasskeyRelyingParty(string id, string name, IEnumerable<string> origins, IEnumerable<string>? topOrigins = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentNullException.ThrowIfNull(origins);
        Id = id; Name = name; Origins = [.. origins]; TopOrigins = [.. topOrigins ?? []];
        if (Origins.IsEmpty || Origins.Any(s => !Valid(s, id))) throw new ArgumentException("Invalid relying party origin.", nameof(origins));
        if (TopOrigins.Any(s => !Valid(s, null))) throw new ArgumentException("Invalid top origin.", nameof(topOrigins));
    }
    private static bool Valid(string text, string? id) => Serialized(text, out var uri) &&
        (id == null || Secure(uri) && (uri.Host.Equals(id, StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith("." + id, StringComparison.OrdinalIgnoreCase)));
    private static bool Serialized(string text, out Uri uri) => Uri.TryCreate(text, UriKind.Absolute, out uri!) && uri.Scheme is "http" or "https" &&
        text == uri.GetLeftPart(UriPartial.Authority) && uri.UserInfo.Length == 0 && uri.IdnHost == uri.Host.Trim('[', ']');
    private static bool Secure(Uri uri) => uri.Scheme == "https" || uri.Host == "localhost" || uri.Host.EndsWith(".localhost", StringComparison.Ordinal);
    /// <summary>Relying party domain.</summary>
    public string Id { get; }
    /// <summary>Display name.</summary>
    public string Name { get; }
    /// <summary>Allowed origins for browser responses.</summary>
    public ImmutableArray<string> Origins { get; }
    /// <summary>Permitted embedding origins.</summary>
    public ImmutableArray<string> TopOrigins { get; }
    /// <summary>
    /// Origins on other domains whose responses are accepted like <see cref="Origins"/>, such as a customer's own
    /// domain. Browsers allow them only when <c>https://{Id}/.well-known/webauthn</c> lists them, so publish that
    /// document with the same list. Each must be a serialized https origin, or http on localhost or a *.localhost host.
    /// </summary>
    /// <exception cref="ArgumentException">A related origin is not a serialized secure origin.</exception>
    /// <example><code>
    /// static PasskeyRelyingParty Site() =&gt;
    ///     new("app.example", "Notes", ["https://app.example"]) { RelatedOrigins = ["https://login.shop.example"] };
    /// </code></example>
    public ImmutableArray<string> RelatedOrigins
    {
        get => relatedOrigins;
        init
        {
            if (value.IsDefault || value.Any(s => !Serialized(s, out var uri) || !Secure(uri))) throw new ArgumentException("Invalid related origin.", nameof(value));
            relatedOrigins = value;
        }
    }
    private readonly ImmutableArray<string> relatedOrigins = [];
    internal bool AllowsOrigin(string origin) => Origins.Contains(origin) || relatedOrigins.Contains(origin);
}

/// <summary>Account for registration.</summary>
/// <param name="Id">Subject encoded as the user handle.</param>
/// <param name="Name">Account name.</param>
/// <param name="DisplayName">Optional friendly name.</param>
/// <example><code>
/// static Task&lt;PasskeyCeremony&gt; EnrollAsync(PasskeyService service, PasskeyRelyingParty site) =&gt;
///     service.StartRegistrationAsync(site, new PasskeyUser("user-7", "alex"));
/// </code></example>
public sealed record PasskeyUser(string Id, string Name, string? DisplayName = null);
/// <summary>Keep the ceremony ID in protected session state. Send only Options to the browser.</summary>
/// <param name="CeremonyId">Single-use challenge lookup key.</param>
/// <param name="Options">Public-key options in browser JSON form.</param>
/// <example><code>
/// static Task&lt;PasskeyCeremony&gt; EnrollAsync(PasskeyService service, PasskeyRelyingParty site) =&gt;
///     service.StartRegistrationAsync(site, new PasskeyUser("user-7", "alex"));
/// </code></example>
public sealed record PasskeyCeremony(Secret CeremonyId, JsonObject Options);

/// <summary>Outcome of a registration or assertion. Apply account and MFA policy before creating a session.</summary>
/// <example><code>
/// static bool Verified(PasskeyResult result) =&gt; result is PasskeyResult.Accepted { UserVerified: true };
/// </code></example>
public abstract record PasskeyResult
{
    private PasskeyResult() { }
    /// <summary>The operation committed.</summary>
    /// <param name="Passkey">Credential after the operation.</param>
    /// <param name="UserVerified">Whether the authenticator verified the user.</param>
    /// <example><code>
    /// static bool Verified(PasskeyResult result) =&gt; result is PasskeyResult.Accepted { UserVerified: true };
    /// </code></example>
    public sealed record Accepted(Passkey Passkey, bool UserVerified) : PasskeyResult;
    /// <summary>The operation was refused.</summary>
    /// <param name="Reason">Stable failure reason for internal use.</param>
    /// <example><code>
    /// static bool Expired(PasskeyResult result) =&gt;
    ///     result is PasskeyResult.Refused { Reason: PasskeyFailure.ExpiredChallenge };
    /// </code></example>
    public sealed record Refused(PasskeyFailure Reason) : PasskeyResult;
}

public sealed partial class IdentityEvent
{
    /// <summary>Public credential identifier for a passkey event.</summary>
    public string? CredentialId { get; internal init; }
    /// <summary>Backup eligibility at registration.</summary>
    public bool? MultiDevice { get; internal init; }
    /// <summary>Authenticator verification flag at sign-in.</summary>
    public bool? UserVerified { get; internal init; }
}

/// <summary>WebAuthn persistence, policy and audit configuration.</summary>
/// <example><code>
/// static PasskeyServiceOptions ForTests() =&gt; new()
/// {
///     Challenges = new MemoryPasskeyChallengeStore(), Store = new MemoryPasskeyStore()
/// };
/// </code></example>
public sealed record PasskeyServiceOptions
{
    /// <summary>Account credentials.</summary>
    public required IPasskeyStore Store { get; init; }
    /// <summary>Pending browser challenges.</summary>
    public required IPasskeyChallengeStore Challenges { get; init; }
    /// <summary>Time source for challenges, usage and rate limits.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Registration cap across relying parties.</summary>
    public int MaxPasskeysPerUser { get; init; } = 25;
    /// <summary>Browser timeout and single-use challenge lifetime.</summary>
    public TimeSpan ChallengeLifetime { get; init; } = TimeSpan.FromMinutes(5);
    /// <summary>Require authenticator verification in both ceremonies.</summary>
    public bool RequireUserVerification { get; init; }
    /// <summary>Algorithms offered for registration in preference order.</summary>
    public ImmutableArray<PasskeyAlgorithm> Algorithms { get; init; } = [PasskeyAlgorithm.EdDSA, PasskeyAlgorithm.ES256, PasskeyAlgorithm.RS256];
    /// <summary>Shared limiter. Defaults to an in-process budget per service.</summary>
    public IRateLimiter? RateLimiter { get; init; }
    /// <summary>Report throttling without blocking.</summary>
    public bool LogOnly { get; init; }
    /// <summary>Optional audit hook.</summary>
    public Func<IdentityEvent, CancellationToken, Task>? OnEventAsync { get; init; }
    /// <summary>Optional diagnostics for auxiliary hook failures.</summary>
    public ILogger? Logger { get; init; }
}

/// <summary>Register, verify and manage passkeys. Reuse the service across requests.</summary>
/// <example>
/// <code run="true">
/// var site = new PasskeyRelyingParty("app.example", "Blog", ["https://app.example"]);
/// var passkeys = new PasskeyService(new()
/// {
///     Store = new MemoryPasskeyStore(), Challenges = new MemoryPasskeyChallengeStore()
/// });
/// var start = await passkeys.StartRegistrationAsync(site, new("user-7", "alex"));
/// if (start.Options.Count == 0) throw new InvalidOperationException();
/// </code>
/// </example>
public sealed class PasskeyService
{
    private readonly PasskeyServiceOptions options;
    private readonly IPasskeyStore store;
    private readonly IRateLimiter limiter;
    private readonly int timeout;
    private readonly string verification;
    private static readonly Action<ILogger, string, Exception?> Failure = LoggerMessage.Define<string>(LogLevel.Warning, new EventId(8, "PasskeyFailure"), "Passkey operation failed during {Operation}");
    /// <summary>Validate registration policy and platform support.</summary>
    public PasskeyService(PasskeyServiceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Store);
        ArgumentNullException.ThrowIfNull(options.Challenges);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxPasskeysPerUser);
        if (options.ChallengeLifetime.Ticks % TimeSpan.TicksPerMillisecond != 0 || options.ChallengeLifetime.TotalMilliseconds is <= 0 or > int.MaxValue) throw new ArgumentOutOfRangeException(nameof(options));
        if (options.Algorithms.IsDefaultOrEmpty || options.Algorithms.Distinct().Count() != options.Algorithms.Length || options.Algorithms.Any(a => !Enum.IsDefined(a))) throw new ArgumentException("Specify distinct supported algorithms.", nameof(options));
        if (!MLDsa.IsSupported && options.Algorithms.Any(a => a is PasskeyAlgorithm.MLDsa44 or PasskeyAlgorithm.MLDsa65 or PasskeyAlgorithm.MLDsa87)) throw new PlatformNotSupportedException("ML-DSA is unavailable.");
        this.options = options; store = options.Store;
        limiter = options.RateLimiter ?? new DefaultRateLimiter(new MemoryRateLimitStore(), options.Clock);
        timeout = (int)options.ChallengeLifetime.TotalMilliseconds;
        verification = options.RequireUserVerification ? "required" : "preferred";
    }
    /// <summary>Maximum registrations for one account.</summary>
    public int MaxPasskeysPerUser => options.MaxPasskeysPerUser;
    /// <summary>Authentication method reference for proof of possession.</summary>
    public static string AuthenticationMethodReference => "pop";
    private DateTimeOffset Now() => DateTimeOffset.FromUnixTimeMilliseconds(options.Clock.GetUtcNow().ToUnixTimeMilliseconds());
    internal const int MaxNameLength = 64;
    private static string Label(string? name)
    {
        string value = (name ?? "").AsSpan().Trim(Identifiers.Whitespace).ToString();
        return value.Length == 0 ? "Passkey" : string.Concat(value.EnumerateRunes().Take(MaxNameLength));
    }
    private static string RandomId() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
    private static JsonArray Descriptors(IEnumerable<Passkey> records)
    {
        var items = new JsonArray();
        foreach (var p in records)
        {
            var hints = new JsonArray();
            foreach (string hint in p.Transports) hints.Add((JsonNode?)hint);
            items.Add((JsonNode)new JsonObject { ["type"] = "public-key", ["id"] = p.CredentialId, ["transports"] = hints });
        }
        return items;
    }
    private async Task<PasskeyCeremony> StartAsync(PasskeyRelyingParty rp, string? subject, PasskeyCeremonyKind kind, JsonObject json, CancellationToken ct)
    {
        var challenge = RandomId();
        var id = RandomId();
        json["challenge"] = challenge;
        json["timeout"] = timeout;
        await options.Challenges.PutAsync(id, new(challenge, kind, rp.Id, subject, Now() + options.ChallengeLifetime), ct).ConfigureAwait(false);
        return new(new Secret(id), json);
    }
    /// <summary>Begin registration for a recently authenticated account.</summary>
    public async Task<PasskeyCeremony> StartRegistrationAsync(PasskeyRelyingParty relyingParty, PasskeyUser user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(relyingParty);
        ArgumentNullException.ThrowIfNull(user);
        var handle = new UTF8Encoding(false, true).GetBytes(user.Id);
        if (handle.Length is 0 or > 64) throw new ArgumentException("Expected 1 to 64 UTF-8 bytes.", nameof(user));
        await ThrottleAsync("passkey:start:registration:" + user.Id, user.Id, null, cancellationToken).ConfigureAwait(false);
        var existing = await store.ListAsync(user.Id, null, cancellationToken).ConfigureAwait(false);
        if (existing.Length >= MaxPasskeysPerUser) throw new IdentityException(IdentityErrorCode.PasskeyLimitReached);
        var algorithms = new JsonArray();
        foreach (var a in options.Algorithms) algorithms.Add((JsonNode)new JsonObject { ["type"] = "public-key", ["alg"] = (int)a });
        return await StartAsync(relyingParty, user.Id, PasskeyCeremonyKind.Registration, new JsonObject
        {
            ["rp"] = new JsonObject { ["id"] = relyingParty.Id, ["name"] = relyingParty.Name },
            ["user"] = new JsonObject { ["id"] = Base64Url.EncodeToString(handle), ["name"] = user.Name, ["displayName"] = user.DisplayName ?? user.Name },
            ["attestation"] = "none",
            ["pubKeyCredParams"] = algorithms,
            ["excludeCredentials"] = Descriptors(existing.Where(p => p.RpId == relyingParty.Id)),
            ["authenticatorSelection"] = new JsonObject { ["residentKey"] = "required", ["requireResidentKey"] = true, ["userVerification"] = verification }
        }, cancellationToken).ConfigureAwait(false);
    }
    /// <summary>Begin a discoverable or account-bound assertion. Supply a trusted anonymous rate-limit key for public endpoints. Without a user or key the built-in limiter is skipped, so throttle the route upstream.</summary>
    public async Task<PasskeyCeremony> StartAuthenticationAsync(PasskeyRelyingParty relyingParty, string? userId = null, string? rateLimitKey = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(relyingParty);
        if (userId != null || rateLimitKey != null)
            await ThrottleAsync(userId == null ? "passkey:start:anonymous:" + rateLimitKey : "passkey:start:user:" + userId, userId, null, cancellationToken).ConfigureAwait(false);
        var json = new JsonObject { ["rpId"] = relyingParty.Id, ["userVerification"] = verification };
        if (userId != null)
        {
            var existing = await store.ListAsync(userId, relyingParty.Id, cancellationToken).ConfigureAwait(false);
            if (existing.IsEmpty) throw new IdentityException(IdentityErrorCode.PasskeyNotRegistered);
            json["allowCredentials"] = Descriptors(existing);
        }
        return await StartAsync(relyingParty, userId, PasskeyCeremonyKind.Authentication, json, cancellationToken).ConfigureAwait(false);
    }
    private async Task<PasskeyChallenge?> TakeAsync(string id, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(id)) return null;
        var challenge = await options.Challenges.TakeAsync(id, ct).ConfigureAwait(false);
        return challenge != null && challenge.ExpiresAt.ToUnixTimeMilliseconds() > Now().ToUnixTimeMilliseconds() ? challenge : null;
    }
    private async Task<PasskeyResult> RefuseAsync(string? userId, string? credentialId, string reason, bool registration, CancellationToken ct)
    {
        await EmitAsync(new(registration ? "passkey.registration.failed" : "passkey.verify.failed", userId) { Reason = reason, CredentialId = credentialId }, ct).ConfigureAwait(false);
        return new PasskeyResult.Refused(reason switch { "invalid" => PasskeyFailure.Invalid, "expired_challenge" => PasskeyFailure.ExpiredChallenge, "duplicate" => PasskeyFailure.Duplicate, "limit_reached" => PasskeyFailure.LimitReached, "unknown_passkey" => PasskeyFailure.UnknownPasskey, "sign_count" => PasskeyFailure.SignCount, "replayed" => PasskeyFailure.Replayed, _ => throw new InvalidOperationException() });
    }
    private static bool Malformed(Exception ex) => ex is FormatException or JsonException or CryptographicException or ArgumentException or InvalidOperationException or NotSupportedException;
    /// <summary>Spend a registration challenge, validate and atomically insert the credential.</summary>
    public async Task<PasskeyResult> FinishRegistrationAsync(PasskeyRelyingParty relyingParty, Secret ceremonyId, string userId, JsonElement response, string? name = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(relyingParty);
        ArgumentException.ThrowIfNullOrEmpty(userId);
        Task<PasskeyResult> FailAsync(string reason) => RefuseAsync(userId, null, reason, true, cancellationToken);
        var challenge = await TakeAsync((ceremonyId ?? throw new ArgumentNullException(nameof(ceremonyId))).Expose(), cancellationToken).ConfigureAwait(false);
        if (challenge == null) return await FailAsync("expired_challenge").ConfigureAwait(false);
        if (challenge.Ceremony != PasskeyCeremonyKind.Registration || challenge.RpId != relyingParty.Id || challenge.UserId != userId) return await FailAsync("invalid").ConfigureAwait(false);
        Passkey p;
        bool verified;
        var now = Now();
        try { p = WebAuthn.Register(response, challenge, relyingParty, options, Label(name), now, out verified); }
        catch (Exception ex) when (Malformed(ex)) { return await FailAsync("invalid").ConfigureAwait(false); }
        var result = await store.AddAsync(p, MaxPasskeysPerUser, cancellationToken).ConfigureAwait(false);
        if (result != PasskeyAddResult.Added) return await FailAsync(result == PasskeyAddResult.LimitReached ? "limit_reached" : "duplicate").ConfigureAwait(false);
        await EmitAsync(new("passkey.registered", userId) { CredentialId = p.CredentialId, MultiDevice = p.MultiDevice }, cancellationToken).ConfigureAwait(false);
        return new PasskeyResult.Accepted(p, verified);
    }
    /// <summary>Spend the challenge and commit a verified assertion before returning the account.</summary>
    public async Task<PasskeyResult> FinishAuthenticationAsync(PasskeyRelyingParty relyingParty, Secret ceremonyId, JsonElement response, string? userId = null, string? rateLimitKey = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(relyingParty);
        var challenge = await TakeAsync((ceremonyId ?? throw new ArgumentNullException(nameof(ceremonyId))).Expose(), cancellationToken).ConfigureAwait(false);
        string? subject = userId ?? challenge?.UserId;
        string id;
        try { id = WebAuthn.Id(response); } catch (InvalidOperationException) { id = ""; }
        string? key = subject != null ? "passkey:verify:" + subject : rateLimitKey != null ? "passkey:verify:anonymous:" + rateLimitKey : null;
        Task<PasskeyResult> FailAsync(string reason) => RefuseAsync(subject, id.Length > 0 ? id : null, reason, false, cancellationToken);
        if (key != null) await ThrottleAsync(key, subject, id.Length > 0 ? id : null, cancellationToken).ConfigureAwait(false);
        if (challenge == null) return await FailAsync("expired_challenge").ConfigureAwait(false);
        if (challenge.Ceremony != PasskeyCeremonyKind.Authentication || challenge.RpId != relyingParty.Id || userId != null && userId != challenge.UserId) return await FailAsync("invalid").ConfigureAwait(false);
        var p = id.Length == 0 ? null : await store.FindAsync(id, cancellationToken).ConfigureAwait(false);
        if (p == null || p.RpId != relyingParty.Id || p.CredentialId != id) return await FailAsync("unknown_passkey").ConfigureAwait(false);
        subject ??= p.UserId;
        if (subject != p.UserId || string.IsNullOrEmpty(subject)) return await FailAsync("invalid").ConfigureAwait(false);
        AuthenticatorData data;
        try { data = WebAuthn.AssertCredential(response, challenge, relyingParty, options.RequireUserVerification, p); }
        catch (Exception ex) when (Malformed(ex)) { return await FailAsync("invalid").ConfigureAwait(false); }
        if (data.Counter <= p.SignCount && p.SignCount != 0) return await FailAsync("sign_count").ConfigureAwait(false);
        var updated = p with { SignCount = data.Counter, BackedUp = (data.Flags & 16) != 0, LastUsedAt = Now() };
        if (!await store.RecordUseAsync(id, new(p.SignCount, data.Counter, updated.BackedUp, updated.LastUsedAt.Value), cancellationToken).ConfigureAwait(false)) return await FailAsync("replayed").ConfigureAwait(false);
        if (key != null) await ResetAsync(key, cancellationToken).ConfigureAwait(false);
        bool verified = (data.Flags & 4) != 0;
        await EmitAsync(new("passkey.verify.succeeded", subject) { CredentialId = id, UserVerified = verified }, cancellationToken).ConfigureAwait(false);
        return new PasskeyResult.Accepted(updated, verified);
    }
    /// <summary>List the account's credentials oldest first.</summary>
    public Task<ImmutableArray<Passkey>> ListAsync(string userId, string? rpId = null, CancellationToken cancellationToken = default) => store.ListAsync(userId, rpId, cancellationToken);
    /// <summary>Set the owner-visible label, trimmed to 64 Unicode code points.</summary>
    public async Task<bool> RenameAsync(string userId, string credentialId, string name, CancellationToken cancellationToken = default)
    {
        if (!await store.RenameAsync(userId, credentialId, Label(name), cancellationToken).ConfigureAwait(false)) return false;
        await EmitAsync(new("passkey.renamed", userId) { CredentialId = credentialId }, cancellationToken).ConfigureAwait(false);
        return true;
    }
    /// <summary>Remove after recent confirmation and checking for other usable sign-in methods.</summary>
    public async Task<bool> RemoveAsync(string userId, string credentialId, CancellationToken cancellationToken = default)
    {
        if (!await store.RemoveAsync(userId, credentialId, cancellationToken).ConfigureAwait(false)) return false;
        await EmitAsync(new("passkey.removed", userId) { CredentialId = credentialId }, cancellationToken).ConfigureAwait(false);
        return true;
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
    private async Task ThrottleAsync(string key, string? userId, string? credentialId, CancellationToken ct)
    {
        RateLimitResult result;
        try { result = await limiter.CheckAsync(key, ct).ConfigureAwait(false) ?? throw new InvalidOperationException(); }
        catch (IdentityException) { throw; }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            if (!options.LogOnly) throw new IdentityException(IdentityErrorCode.RateLimited, TimeSpan.FromSeconds(1), innerException: ex);
            Report("throttle");
            return;
        }
        if (result.Allowed) return;
        await EmitAsync(new("passkey.verify.rate_limited", userId) { CredentialId = credentialId, Enforced = !options.LogOnly, RetryAfter = result.RetryAfter }, ct).ConfigureAwait(false);
        if (!options.LogOnly) throw new IdentityException(IdentityErrorCode.RateLimited, result.RetryAfter);
    }
    private async Task ResetAsync(string key, CancellationToken ct)
    {
        try { await limiter.ResetAsync(key, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { Report("reset"); }
    }
#pragma warning restore CA1031
}

/// <summary>Internal refusal categories. Avoid exposing account details to the browser.</summary>
/// <example><code>
/// static bool Expired(PasskeyResult result) =&gt;
///     result is PasskeyResult.Refused { Reason: PasskeyFailure.ExpiredChallenge };
/// </code></example>
public enum PasskeyFailure
{
    /// <summary>The ceremony did not verify.</summary>
    Invalid,
    /// <summary>Challenge expired, missing or already spent.</summary>
    ExpiredChallenge,
    /// <summary>Already registered.</summary>
    Duplicate,
    /// <summary>No registration slots remain.</summary>
    LimitReached,
    /// <summary>No such credential under the relying party.</summary>
    UnknownPasskey,
    /// <summary>Counter did not advance.</summary>
    SignCount,
    /// <summary>A concurrent operation invalidated the assertion.</summary>
    Replayed
}
