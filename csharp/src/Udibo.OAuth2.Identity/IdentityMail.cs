using System.Buffers.Text;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
namespace Udibo.OAuth2.Identity;

/// <summary>Browser nonce and public SHA-256 binding for a sign-in link. Keep the nonce in an HttpOnly cookie.</summary>
/// <example><code>
/// static SignInLinkBinding NewBinding() =&gt; SignInLinkBinding.Create();
/// </code></example>
public sealed class SignInLinkBinding
{
    /// <summary>URL parameter carrying a sign-in link's browser binding.</summary>
    public const string Parameter = "binding";

    private SignInLinkBinding(Secret nonce)
    {
        Nonce = nonce;
        Binding = Digest(nonce);
    }
    /// <summary>Private browser credential.</summary>
    public Secret Nonce { get; }
    /// <summary>Public digest to include with the request.</summary>
    public string Binding { get; }
    private static string Digest(Secret nonce) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(nonce.Expose())));
    private static bool WellFormed(Secret? value) => value?.Expose() is { Length: 43 } text && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    /// <summary>Retain a well-formed existing nonce or generate a new one.</summary>
    public static SignInLinkBinding Create(Secret? nonce = null) => new(WellFormed(nonce) ? nonce! : new Secret(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32))));
    /// <summary>Check the private browser nonce against the digest recorded at issuance.</summary>
    public static bool Verify(Secret? nonce, string? binding) => WellFormed(nonce) && new Secret(Digest(nonce!)).MatchesPresented(binding);
}

/// <summary>Private delivery data for a single-use email. Never log the message or its address.</summary>
/// <example><code>
/// static bool IsReset(DeliveryMessage value) =&gt; value.Purpose == TokenPurpose.PasswordReset;
/// </code></example>
public sealed class DeliveryMessage
{
    internal DeliveryMessage(TokenPurpose purpose, string to, string subject, CreatedToken created, string? binding, Uri? baseUrl)
    {
        Purpose = purpose; To = to; Subject = subject; Token = created.Token; ExpiresAt = created.ExpiresAt; Binding = binding;
        if (baseUrl != null) Url = BuildUrl(baseUrl, purpose, Token, binding);
    }
    /// <summary>Operation authorized by the link.</summary>
    public TokenPurpose Purpose { get; }
    /// <summary>Delivery address.</summary>
    public string To { get; }
    /// <summary>Account identifier.</summary>
    public string Subject { get; }
    /// <summary>Bearer token to deliver.</summary>
    public Secret Token { get; }
    /// <summary>First invalid instant.</summary>
    public DateTimeOffset ExpiresAt { get; }
    /// <summary>Optional sign-in browser binding.</summary>
    public string? Binding { get; }
    /// <summary>Private URL when a trusted base address is configured.</summary>
    public Secret? Url { get; }
    /// <summary>Build a root-relative identity link for a trusted application origin.</summary>
    public static Secret BuildUrl(Uri baseUrl, TokenPurpose purpose, Secret token, string? binding = null)
    {
        ArgumentNullException.ThrowIfNull(baseUrl);
        ArgumentNullException.ThrowIfNull(token);
        if (!baseUrl.IsAbsoluteUri || baseUrl.Scheme is not ("https" or "http") || baseUrl.UserInfo.Length != 0) throw new ArgumentException("Expected an HTTP origin without user information.", nameof(baseUrl));
        var path = purpose.Value switch { "password-reset" => "/reset-password", "account-unlock" => "/unlock-account", "email-verification" => "/verify-email", "signin" => "/signin-link", _ => throw new ArgumentException("Unknown link purpose.", nameof(purpose)) };
        return BuildTokenUrl(baseUrl, path, token, "token", binding);
    }
    /// <summary>Build a private URL with a custom same-origin path and query parameter, replacing an existing token value.</summary>
    public static Secret BuildTokenUrl(Uri baseUrl, string path, Secret token, string parameter = "token", string? binding = null)
    {
        ArgumentNullException.ThrowIfNull(baseUrl);
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentException.ThrowIfNullOrEmpty(parameter);
        ArgumentNullException.ThrowIfNull(token);
        if (!baseUrl.IsAbsoluteUri || baseUrl.Scheme is not ("https" or "http") || baseUrl.UserInfo.Length != 0) throw new ArgumentException("Expected an HTTP origin.", nameof(baseUrl));
        var target = new Uri(baseUrl, path);
        if (target.GetLeftPart(UriPartial.Authority) != baseUrl.GetLeftPart(UriPartial.Authority) || target.UserInfo.Length != 0)
            throw new ArgumentException("The link must use the configured origin.", nameof(path));
        var fields = System.Web.HttpUtility.ParseQueryString(target.Query);
        fields[parameter] = token.Expose();
        if (binding != null) fields[SignInLinkBinding.Parameter] = binding;
        return new Secret(target.GetLeftPart(UriPartial.Path) + "?" + fields.ToString() + target.Fragment);
    }
}

/// <summary>Shared delivery service and lifetimes for account emails.</summary>
/// <example><code>
/// static TimeSpan LinkLifetime(IdentityMail mail) =&gt; mail.PasswordResetLifetime;
/// </code></example>
public sealed class IdentityMail
{
    /// <summary>Shared service for issuing and claiming links.</summary>
    public required TokenFlowService Tokens { get; init; }
    /// <summary>Send the message privately to its destination.</summary>
    public required Func<DeliveryMessage, CancellationToken, Task> SendAsync { get; init; }
    /// <summary>Optional trusted origin for generating URLs.</summary>
    public Uri? BaseUrl { get; init; }
    /// <summary>Lifetime of a password recovery link.</summary>
    public TimeSpan PasswordResetLifetime { get; init; } = TimeSpan.FromHours(1);
    /// <summary>Lifetime of an address confirmation.</summary>
    public TimeSpan EmailVerificationLifetime { get; init; } = TimeSpan.FromHours(24);
    /// <summary>Lifetime of a self-service unlock link.</summary>
    public TimeSpan AccountUnlockLifetime { get; init; } = TimeSpan.FromHours(1);
    /// <summary>Lifetime of a passwordless sign-in link.</summary>
    public TimeSpan SignInLinkLifetime { get; init; } = TimeSpan.FromMinutes(15);
    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Tokens);
        ArgumentNullException.ThrowIfNull(SendAsync);
        if (BaseUrl != null && (!BaseUrl.IsAbsoluteUri || BaseUrl.Scheme is not ("https" or "http") || BaseUrl.UserInfo.Length != 0)) throw new ArgumentException("Invalid delivery origin.");
        foreach (var ttl in new[] { PasswordResetLifetime, EmailVerificationLifetime, AccountUnlockLifetime, SignInLinkLifetime }) ArgumentOutOfRangeException.ThrowIfLessThan(ttl, TimeSpan.FromMilliseconds(1));
    }
}

/// <example><code>
/// static IdentityService&lt;IUser&gt; Configure(IdentityServiceOptions&lt;IUser&gt; options) =&gt; new(options);
/// </code></example>
public sealed partial class IdentityServiceOptions<TUser>
{
    /// <summary>Email delivery and token lifetime configuration.</summary>
    public IdentityMail? Mail { get; init; }
    /// <summary>Shared limiter for mail requests. Defaults to ten per purpose and address or account per fifteen minutes.</summary>
    public IRateLimiter? MailLimiter { get; init; }
    /// <summary>Per-purpose throttle overrides for password recovery and email links.</summary>
    public System.Collections.Immutable.ImmutableDictionary<TokenPurpose, IRateLimiter> MailLimiters { get; init; } = System.Collections.Immutable.ImmutableDictionary<TokenPurpose, IRateLimiter>.Empty;
    /// <summary>Optional separate sessions to revoke after the atomic credential reset.</summary>
    public IRevocableSessionService? Sessions { get; init; }
}

/// <example><code>
/// static bool HasError(IdentityEvent notice) =&gt; notice.Error is not null;
/// </code></example>
public sealed partial class IdentityEvent
{
    /// <summary>Email address used for this operation.</summary>
    public string? Email { get; internal init; }
    /// <summary>Flow whose credential could not be minted.</summary>
    public string? Flow { get; internal init; }
    /// <summary>Safe failure category, with no message from the delivery or storage provider.</summary>
    public string? Error { get; internal init; }
    /// <summary>Failed delivery operation.</summary>
    public string? Hook { get; internal init; }
    /// <summary>Whether cleanup after a delivery failure completed.</summary>
    public bool? Invalidated { get; internal init; }
    /// <summary>Number of sessions revoked by password recovery.</summary>
    public int? SessionsRevoked { get; internal init; }
}

/// <summary>Possible outcomes of presenting a one-time link.</summary>
/// <example><code>
/// static bool NeedsLogin(LinkResult result) =&gt; result.Status == LinkStatus.SignInRequired;
/// </code></example>
public enum LinkStatus
{
    /// <summary>Unrecognized, used, or no longer bound to this account.</summary>
    Invalid,
    /// <summary>Link lifetime elapsed.</summary>
    Expired,
    /// <summary>Sign in before confirming the address.</summary>
    SignInRequired,
    /// <summary>Switch to the account that requested verification.</summary>
    WrongAccount,
    /// <summary>Open the link in the browser that requested it.</summary>
    OtherBrowser,
    /// <summary>Successfully consumed.</summary>
    Success
}

/// <summary>Result of attempting to redeem a one-time link.</summary>
/// <example><code>
/// static bool NeedsLogin(LinkResult result) =&gt; result.Status == LinkStatus.SignInRequired;
/// </code></example>
public sealed class LinkResult
{
    internal LinkResult(LinkStatus status, string? userId = null, string? email = null) => (Status, UserId, Email) = (status, userId, email);
    /// <summary>Redemption outcome.</summary>
    public LinkStatus Status { get; }
    /// <summary>Account identifier on success.</summary>
    public string? UserId { get; }
    /// <summary>Bound address when applicable.</summary>
    public string? Email { get; }
}

#pragma warning disable CA1031 // Delivery diagnostics exclude arbitrary hook exceptions and sensitive data.
/// <example><code>
/// static Task&lt;IUser?&gt; AuthenticateAsync(IdentityService&lt;IUser&gt; service, string identifier, Secret password) =&gt;
///     service.SignInAsync(identifier, password);
/// </code></example>
public sealed partial class IdentityService<TUser>
{
    private readonly IRateLimiter mailLimiter;
    internal bool HasMail => options.Mail is not null;
    private IdentityMail Mail => options.Mail ?? throw new InvalidOperationException("Configure IdentityServiceOptions.Mail to use email links.");

    private async Task MailLimitAsync(string key, string flow, string email, string? user, CancellationToken ct)
    {
        var purpose = flow switch { "password_reset" => TokenPurpose.PasswordReset, "email_verification" => TokenPurpose.EmailVerification, "account_unlock" => TokenPurpose.AccountUnlock, _ => TokenPurpose.SignIn };
        var limiter = (flow == "signin_code" ? options.SignInCodeLimiter : options.MailLimiters.GetValueOrDefault(purpose)) ?? mailLimiter;
        RateLimitResult check;
        try { check = await limiter.CheckAsync(key, ct).ConfigureAwait(false) ?? throw new InvalidOperationException(); }
        catch (IdentityException) { throw; }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            if (!options.LogOnly) throw new IdentityException(IdentityErrorCode.RateLimited, TimeSpan.FromSeconds(1), innerException: e);
            Report("mail limiter"); return;
        }
        if (check.Allowed) return;
        await EmitAsync(new(flow + ".rate_limited", user) { Email = email, RetryAfter = check.RetryAfter, Enforced = !options.LogOnly }, ct).ConfigureAwait(false);
        if (!options.LogOnly) throw new IdentityException(IdentityErrorCode.RateLimited, check.RetryAfter);
    }

    /// <summary>Request recovery without revealing whether an account exists.</summary>
    public Task RequestPasswordResetAsync(string email, CancellationToken cancellationToken = default)
        => RequestPrivateAsync(email, TokenPurpose.PasswordReset, Mail.PasswordResetLifetime, null, cancellationToken);

    /// <summary>Send a sign-in link to the stored address. Supply the browser's public binding when available.</summary>
    public Task RequestSignInLinkAsync(string email, string? binding = null, TimeSpan? lifetime = null, CancellationToken cancellationToken = default)
        => RequestPrivateAsync(email, TokenPurpose.SignIn, lifetime ?? Mail.SignInLinkLifetime, binding, cancellationToken);

    private async Task RequestPrivateAsync(string input, TokenPurpose purpose, TimeSpan lifetime, string? binding, CancellationToken ct, bool code = false)
    {
        if (!code)
        {
            _ = Mail;
            ArgumentOutOfRangeException.ThrowIfLessThan(lifetime, TimeSpan.FromMilliseconds(1));
        }
        var email = Identifiers.Classify(input).Value;
        bool reset = purpose == TokenPurpose.PasswordReset;
        string flow = code ? "signin_code" : reset ? "password_reset" : "signin_link";
        await MailLimitAsync(code ? EmailOtpService.RateKey(purpose, email) : (reset ? "pwreset:" : "pwless:") + Identifiers.FoldEmail(email), flow, email, null, ct).ConfigureAwait(false);
        var start = Stopwatch.GetTimestamp();
        var user = await options.Users.FindByEmailAsync(email, ct).ConfigureAwait(false);
        try
        {
            string? to = user == null ? null : await options.Users.EmailOfAsync(user, ct).ConfigureAwait(false);
            if (to == null || Identifiers.Classify(to).Value.Length == 0)
                await EmitAsync(new(flow + ".requested") { Email = email }, ct).ConfigureAwait(false);
            else if (code) await IssueCodeAsync(user!.Id, to, email, ct).ConfigureAwait(false);
            else await IssueAsync(purpose, flow, user!.Id, to, email, lifetime, binding, ct).ConfigureAwait(false);
        }
        catch (IdentityException) { throw; }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            Report("mail credential issuance");
            await EmitAsync(new("credential_mint.failed") { Flow = flow, Error = "Credential issuance failed" }, ct).ConfigureAwait(false);
        }
        finally { await HoldAsync(start, ct).ConfigureAwait(false); }
    }

    private async Task HoldAsync(long start, CancellationToken ct)
    {
        var remaining = options.FailedSignInFloor - Stopwatch.GetElapsedTime(start);
        if (remaining > TimeSpan.Zero) await (options.DelayAsync?.Invoke(remaining, ct) ?? Task.Delay(remaining, ct)).ConfigureAwait(false);
    }

    /// <summary>Send address confirmation for the signed-in account.</summary>
    public async Task RequestEmailVerificationAsync(string userId, string email, CancellationToken cancellationToken = default)
    {
        var lifetime = Mail.EmailVerificationLifetime;
        await MailLimitAsync("verifyemail:" + userId, "email_verification", email, userId, cancellationToken).ConfigureAwait(false);
        await IssueAsync(TokenPurpose.EmailVerification, "email_verification", userId, email, email, lifetime, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Send a self-service unlock link to the account's address.</summary>
    public async Task RequestAccountUnlockAsync(string userId, string email, CancellationToken cancellationToken = default)
    {
        var lifetime = Mail.AccountUnlockLifetime;
        await MailLimitAsync("unlock:" + userId, "account_unlock", email, userId, cancellationToken).ConfigureAwait(false);
        await IssueAsync(TokenPurpose.AccountUnlock, "account_unlock", userId, email, email, lifetime, null, cancellationToken).ConfigureAwait(false);
    }

    private async Task IssueAsync(TokenPurpose purpose, string flow, string id, string to, string email, TimeSpan ttl, string? binding, CancellationToken ct)
    {
        var data = new JsonObject { ["email"] = to };
        if (binding != null) data["binding"] = binding;
        var created = await Mail.Tokens.CreateAsync(purpose, id, ttl, data, true, ct).ConfigureAwait(false);
        try { await Mail.SendAsync(new(purpose, to, id, created, binding, Mail.BaseUrl), ct).ConfigureAwait(false); }
        catch (Exception)
        {
            bool invalidated = true;
            try { await Mail.Tokens.ConsumeAsync(purpose, created.Token, CancellationToken.None).ConfigureAwait(false); }
            catch (Exception) { invalidated = false; Report("delivery cleanup"); }
            ct.ThrowIfCancellationRequested();
            var hook = flow switch { "password_reset" => "sendPasswordReset", "account_unlock" => "sendAccountUnlock", "signin_link" => "sendSignInLink", _ => "sendEmailVerification" };
            await EmitAsync(new("delivery.failed") { Hook = hook, Invalidated = invalidated, Error = "Delivery failed" }, ct).ConfigureAwait(false);
        }
        await EmitAsync(new(flow + ".requested", id) { Email = email }, ct).ConfigureAwait(false);
    }
}

public sealed partial class IdentityService<TUser>
{
    /// <summary>Verify the issued address for the signed-in owner. A missing or different session leaves the link unspent.</summary>
    public Task<LinkResult> VerifyEmailAsync(Secret token, string? sessionUserId, CancellationToken cancellationToken = default)
        => RedeemAsync(TokenPurpose.EmailVerification, token, "email_verification", sessionUserId, null, false, cancellationToken);
    /// <summary>Redeem an unlock link still addressed to its owner.</summary>
    public Task<LinkResult> UnlockAccountAsync(Secret token, CancellationToken cancellationToken = default)
        => RedeemAsync(TokenPurpose.AccountUnlock, token, "account_unlock", null, null, false, cancellationToken);
    /// <summary>Claim a sign-in link. Set requireBinding when the application always binds links to the requesting browser.</summary>
    public Task<LinkResult> ConsumeSignInLinkAsync(Secret token, Secret? nonce = null, bool requireBinding = false, CancellationToken cancellationToken = default)
        => RedeemAsync(TokenPurpose.SignIn, token, "signin_link", null, nonce, requireBinding, cancellationToken);

    private async Task<LinkResult> RedeemAsync(TokenPurpose purpose, Secret token, string flow, string? session, Secret? nonce, bool requireBinding, CancellationToken ct)
    {
        var tokens = Mail.Tokens;
        var status = await tokens.InspectAsync(purpose, token, ct).ConfigureAwait(false);
        if (status is TokenStatus.Expired) return await FailAsync(LinkStatus.Expired, "expired").ConfigureAwait(false);
        if (status is not TokenStatus.Valid valid) return await FailAsync(LinkStatus.Invalid, "invalid").ConfigureAwait(false);
        string? email = null;
        if (valid.Data?.TryGetPropertyValue("email", out var nodeEmail) == true &&
           (nodeEmail is not JsonValue address || !address.TryGetValue<string>(out email) || string.IsNullOrEmpty(email)))
            return await FailAsync(LinkStatus.Invalid, "invalid").ConfigureAwait(false);
        string id = valid.Subject;
        if (purpose == TokenPurpose.EmailVerification)
        {
            if (string.IsNullOrEmpty(session)) return new(LinkStatus.SignInRequired);
            if (session != id) return new(LinkStatus.WrongAccount);
            await options.Users.MarkEmailVerifiedAsync(id, email, ct).ConfigureAwait(false);
        }
        else if (email != null && (await options.Users.FindByEmailAsync(email, ct).ConfigureAwait(false))?.Id != id)
            return await FailAsync(LinkStatus.Invalid, "invalid").ConfigureAwait(false);
        if (purpose == TokenPurpose.SignIn)
        {
            JsonNode? node = null; bool bound = valid.Data?.TryGetPropertyValue("binding", out node) == true;
            if (bound ? node is not JsonValue binding || !binding.TryGetValue<string>(out var value) || !SignInLinkBinding.Verify(nonce, value) : requireBinding)
                return await FailAsync(LinkStatus.OtherBrowser, "other_browser").ConfigureAwait(false);
        }
        var consumed = await tokens.ConsumeAsync(purpose, token, ct).ConfigureAwait(false);
        if (consumed == null || consumed.Subject != id || !JsonNode.DeepEquals(consumed.Data, valid.Data))
            return await FailAsync(LinkStatus.Invalid, "invalid").ConfigureAwait(false);
        if (purpose == TokenPurpose.AccountUnlock && options.Lockout != null) await options.Lockout.ResetAsync(id, ct).ConfigureAwait(false);
        if (purpose != TokenPurpose.PasswordReset)
            await EmitAsync(new(flow + (purpose == TokenPurpose.SignIn ? ".consumed" : ".completed"), id) { Email = purpose == TokenPurpose.EmailVerification ? email : null }, ct).ConfigureAwait(false);
        return new(LinkStatus.Success, id, purpose == TokenPurpose.AccountUnlock ? null : email);

        async Task<LinkResult> FailAsync(LinkStatus kind, string reason)
        {
            await EmitAsync(new(flow + ".failed") { Reason = purpose == TokenPurpose.PasswordReset ? "invalid_token" : reason }, ct).ConfigureAwait(false);
            return new(kind);
        }
    }

    /// <summary>Recover a password and revoke the account's sessions. Returns the account ID on success and null for an invalid link.</summary>
    public async Task<string?> ResetPasswordAsync(Secret token, Secret password, CancellationToken cancellationToken = default)
    {
        _ = Mail;
        ArgumentNullException.ThrowIfNull(password);
        if (password.Expose().Length == 0) throw new IdentityException(IdentityErrorCode.WeakPassword);
        var ct = cancellationToken;
        await options.PasswordPolicy.AssertAsync(password, ct).ConfigureAwait(false);
        var result = await RedeemAsync(TokenPurpose.PasswordReset, token, "password_reset", null, null, false, ct).ConfigureAwait(false);
        if (result.UserId is not { } id) return null;
        string reason = "credential_write_failed";
        try
        {
            var credential = await options.Passwords.HashAsync(password, ct).ConfigureAwait(false);
            int revoked = await options.Users.ResetCredentialAsync(id, credential, ct).ConfigureAwait(false);
            // Once the credential changes, finish revocation even if the client disconnects.
            ct = CancellationToken.None;
            try { await Mail.Tokens.InvalidateAsync(TokenPurpose.SignIn, id, ct).ConfigureAwait(false); }
            catch (Exception) when (!ct.IsCancellationRequested) { Report("sign-in link invalidation"); }
            if (options.Codes != null && result.Email != null)
            {
                try { await options.Codes.InvalidateAsync(result.Email, TokenPurpose.SignIn, ct).ConfigureAwait(false); }
                catch (Exception) { Report("sign-in code invalidation"); }
            }
            reason = "session_revocation_failed";
            if (options.Sessions != null) revoked += await options.Sessions.RevokeAllByUserAsync(id, ct).ConfigureAwait(false);
            reason = "lockout_reset_failed";
            if (options.Lockout != null) await options.Lockout.ResetAsync(id, ct).ConfigureAwait(false);
            await EmitAsync(new("password_reset.completed", id) { SessionsRevoked = revoked }, ct).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            return id;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            await EmitAsync(new("password_reset.failed", id) { Reason = reason }, ct).ConfigureAwait(false);
            throw;
        }
    }
}
