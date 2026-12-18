using System.Diagnostics;

namespace Udibo.OAuth2.Identity;

/// <summary>A one-time sign-in code sent only to the account's stored address.</summary>
/// <param name="To">Destination address.</param>
/// <param name="Subject">Account identifier.</param>
/// <param name="Code">Private credential.</param>
/// <param name="ExpiresAt">First invalid instant.</param>
/// <example><code>
/// static string Destination(CodeDeliveryMessage message) =&gt; message.To;
/// </code></example>
public sealed record CodeDeliveryMessage(string To, string Subject, Secret Code, DateTimeOffset ExpiresAt);

public sealed partial class IdentityServiceOptions<TUser>
{
    /// <summary>Email code service without a standalone limiter. Set SignInCodeLimiter for issuance and verification.</summary>
    public EmailOtpService? Codes { get; init; }
    /// <summary>Send sign-in codes privately to the stored address.</summary>
    public Func<CodeDeliveryMessage, CancellationToken, Task>? SendCodeAsync { get; init; }
    /// <summary>Override the default shared mail limiter for email code requests and guesses.</summary>
    public IRateLimiter? SignInCodeLimiter { get; init; }
}

#pragma warning disable CA1031 // Isolate application delivery and cleanup failures. Never log their contents.
public sealed partial class IdentityService<TUser>
{
    private EmailOtpService Codes => options.Codes ?? throw new InvalidOperationException("Configure Codes and SendCodeAsync to use email codes.");
    /// <summary>Request a sign-in code without disclosing account existence.</summary>
    public Task RequestSignInCodeAsync(string email, CancellationToken cancellationToken = default)
    {
        _ = Codes;
        return RequestPrivateAsync(email, TokenPurpose.SignIn, TimeSpan.Zero, null, cancellationToken, true);
    }

    private async Task IssueCodeAsync(string id, string to, string email, CancellationToken ct)
    {
        await Codes.RequestForSubjectAsync(to, TokenPurpose.SignIn, id, async (code, receipt, token) =>
        {
            try { await options.SendCodeAsync!(new(to, id, code, receipt.ExpiresAt), token).ConfigureAwait(false); }
            catch (Exception)
            {
                bool invalidated = true;
                try { await Codes.InvalidateCodeAsync(receipt.Id, CancellationToken.None).ConfigureAwait(false); }
                catch (Exception) { invalidated = false; Report("code cleanup"); }
                token.ThrowIfCancellationRequested();
                await EmitAsync(new("delivery.failed") { Hook = "sendSignInCode", Invalidated = invalidated, Error = "Delivery failed" }, token).ConfigureAwait(false);
            }
        }, ct).ConfigureAwait(false);
        await EmitAsync(new("signin_code.requested", id) { Email = email }, ct).ConfigureAwait(false);
    }

    /// <summary>Return the account ID on success. Hold unknown accounts, expiry, incorrect codes and exhausted attempts to the failed-sign-in floor before returning null.</summary>
    public async Task<string?> VerifySignInCodeAsync(string email, Secret code, CancellationToken cancellationToken = default)
    {
        var otp = Codes;
        var ct = cancellationToken;
        var input = Identifiers.Classify(email).Value;
        var key = EmailOtpService.RateKey(TokenPurpose.SignIn, input);
        await MailLimitAsync(key, "signin_code", input, null, ct).ConfigureAwait(false);
        var start = Stopwatch.GetTimestamp();
        var user = await options.Users.FindByEmailAsync(input, ct).ConfigureAwait(false);
        string? address = null;
        if (user != null)
        {
            try
            {
                var stored = await options.Users.EmailOfAsync(user, ct).ConfigureAwait(false);
                if (stored != null && Identifiers.Classify(stored).Value.Length != 0) address = stored;
            }
            catch (Exception) when (!ct.IsCancellationRequested) { Report("stored address lookup"); }
        }
        var result = await otp.VerifyForSubjectAsync(address ?? input, TokenPurpose.SignIn, user?.Id, code, ct).ConfigureAwait(false);
        if (address is null || user is null || result != VerifyOtpResult.Success)
        {
            var reason = address is null ? "unknown_email" : result switch { VerifyOtpResult.Expired => "expired", VerifyOtpResult.Locked => "locked", _ => "invalid" };
            await EmitAsync(new("signin_code.failed") { Email = input, Reason = reason }, ct).ConfigureAwait(false);
            await HoldAsync(start, ct).ConfigureAwait(false);
            return null;
        }
        try { await (options.SignInCodeLimiter ?? mailLimiter).ResetAsync(key, ct).ConfigureAwait(false); }
        catch (Exception) when (!ct.IsCancellationRequested) { Report("code throttle reset"); }
        await EmitAsync(new("signin_code.verified", user.Id), ct).ConfigureAwait(false);
        return user.Id;
    }
}
