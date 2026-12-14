using Microsoft.Extensions.Logging;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2.Identity;

/// <summary>Trusted request attributes supplied to the CAPTCHA verifier.</summary>
/// <param name="Ip">Client address obtained from a trusted transport or proxy.</param>
/// <param name="Action">Operation the challenge was issued for.</param>
/// <example><code>
/// static Task&lt;CaptchaVerifyResult&gt; VerifyAsync(CaptchaProvider provider, Secret token, CaptchaVerifyContext context) =&gt;
///     provider(token, context);
/// </code></example>
public sealed record CaptchaVerifyContext(string? Ip = null, string? Action = null);
/// <summary>Provider verdict after checking the token and its context.</summary>
/// <param name="Success">True only if the challenge was accepted.</param>
/// <param name="Score">Optional provider confidence score.</param>
/// <example><code>
/// static Task&lt;CaptchaVerifyResult&gt; VerifyAsync(CaptchaProvider provider, Secret token, CaptchaVerifyContext context) =&gt;
///     provider(token, context);
/// </code></example>
public sealed record CaptchaVerifyResult(bool Success, double? Score = null);
/// <summary>Verify a challenge token server-side.</summary>
/// <example><code>
/// static Task&lt;CaptchaVerifyResult&gt; VerifyAsync(CaptchaProvider provider, Secret token, CaptchaVerifyContext context) =&gt;
///     provider(token, context);
/// </code></example>
public delegate Task<CaptchaVerifyResult> CaptchaProvider(Secret token, CaptchaVerifyContext? context, CancellationToken cancellationToken = default);
/// <summary>Application decision, including whether the provider was available.</summary>
/// <param name="Passed">Whether the caller may proceed.</param>
/// <param name="Challenged">Whether a provider was configured.</param>
/// <param name="Degraded">Whether an outage policy determined the result.</param>
/// <param name="Score">Confidence supplied with a real verdict.</param>
/// <example><code>
/// static Task&lt;CaptchaOutcome&gt; ChallengeAsync(CaptchaProvider provider, Secret token) =&gt;
///     Captcha.VerifyAsync(provider, token, failOpen: false);
/// </code></example>
public sealed record CaptchaOutcome(bool Passed, bool Challenged, bool Degraded, double? Score = null);

#pragma warning disable CA1031 // Callers choose the outage policy for injected providers and transports. Caller cancellation propagates.
/// <summary>Evaluate an optional CAPTCHA before running a protected operation.</summary>
/// <example><code>
/// static Task&lt;CaptchaOutcome&gt; ChallengeAsync(CaptchaProvider provider, Secret token) =&gt;
///     Captcha.VerifyAsync(provider, token, failOpen: false);
/// </code></example>
public static class Captcha
{
    /// <summary>Missing tokens and refusals always fail when configured. Specify failOpen only to allow requests during a provider outage.</summary>
    public static async Task<CaptchaOutcome> VerifyAsync(CaptchaProvider? provider, Secret? token, bool failOpen, CaptchaVerifyContext? context = null, ILogger? logger = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (provider is null) return new(true, false, false);
        if (token is null || token.Expose().Length == 0) return new(false, true, false);
        try
        {
            var result = await provider(token, context, cancellationToken).ConfigureAwait(false);
            return result is null ? new(false, true, true) : new(result.Success, true, false, result.Score);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            ProtectionLog.Unavailable(logger, "CAPTCHA", failOpen);
            return new(failOpen, true, true);
        }
    }
}

public sealed partial class IdentityEvent
{
    /// <summary>Policy validator that could not complete.</summary>
    public string? Validator { get; internal init; }
    /// <summary>Whether a failed check allowed the operation to proceed.</summary>
    public bool? FailedOpen { get; internal init; }
}

/// <summary>Options for the Pwned Passwords range API. Use an HttpClient with redirects disabled and PublicNetwork.CreateHandler for public endpoints.</summary>
/// <example><code>
/// static BreachedPasswordOptions Strict() =&gt; new() { FailOpen = false };
/// </code></example>
public sealed record BreachedPasswordOptions
{
    /// <summary>Whether to accept a password if the API is unavailable. Choose explicitly.</summary>
    public required bool FailOpen { get; init; }
    /// <summary>Minimum breach count that causes rejection.</summary>
    public int Threshold { get; init; } = 1;
    /// <summary>Deadline including response body consumption.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(3);
    /// <summary>Maximum accepted body size.</summary>
    public int MaxResponseBytes { get; init; } = 1024 * 1024;
    /// <summary>Trusted HTTPS range endpoint with a trailing slash.</summary>
    public Uri BaseUrl { get; init; } = new("https://api.pwnedpasswords.com/range/");
    /// <summary>Optional unavailability notification.</summary>
    public Func<IdentityEvent, CancellationToken, Task>? OnEventAsync { get; init; }
    /// <summary>Optional diagnostics without password material or upstream error text.</summary>
    public ILogger? Logger { get; init; }
}
/// <summary>Check a candidate password by disclosing only the first five hexadecimal digest characters.</summary>
/// <example><code>
/// static Task&lt;string?&gt; CheckAsync(BreachedPasswordValidator validator, Secret password) =&gt;
///     validator.ValidateAsync(password);
/// </code></example>
public sealed class BreachedPasswordValidator
{
    private readonly HttpClient http;
    private readonly BreachedPasswordOptions options;
    /// <summary>Use a dedicated client without ambient credentials or redirects. The caller retains ownership.</summary>
    public BreachedPasswordValidator(HttpClient httpClient, BreachedPasswordOptions options)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Threshold);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxResponseBytes);
        if (options.Timeout <= TimeSpan.Zero || options.Timeout.TotalMilliseconds > int.MaxValue) throw new ArgumentOutOfRangeException(nameof(options));
        if (options.BaseUrl is not { IsAbsoluteUri: true, Scheme: "https", UserInfo: "", Query: "", Fragment: "" } || !options.BaseUrl.AbsolutePath.EndsWith('/')) throw new ArgumentException("Expected an HTTPS range endpoint ending in a slash.", nameof(options));
        http = httpClient;
        this.options = options;
    }

    private static string Digest(Secret password)
    {
        var bytes = Encoding.UTF8.GetBytes(password.Expose());
#pragma warning disable CA5350 // Only the range lookup protocol requires SHA-1. Password storage uses PBKDF2.
        try { return Convert.ToHexString(SHA1.HashData(bytes)); }
#pragma warning restore CA5350
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    /// <summary>Use as a PasswordPolicy validator. Return feedback for a rejected password, otherwise null.</summary>
    public async Task<string?> ValidateAsync(Secret password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        cancellationToken.ThrowIfCancellationRequested();
        string digest = Digest(password);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(options.Timeout);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(options.BaseUrl, digest[..5]));
        request.Headers.Add("Add-Padding", "true");
        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength > options.MaxResponseBytes) throw new InvalidDataException();
            await response.Content.LoadIntoBufferAsync(options.MaxResponseBytes, deadline.Token).ConfigureAwait(false);
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token).ConfigureAwait(false);
            if (bytes.Length > options.MaxResponseBytes) throw new InvalidDataException();
            var body = Encoding.UTF8.GetString(bytes).TrimStart('\uFEFF');
            foreach (var line in body.Split('\n'))
            {
                var trimmed = line.AsSpan().Trim();
                if (trimmed.Length > 36 && trimmed[35] == ':' && trimmed[..35].SequenceEqual(digest.AsSpan(5)) && long.TryParse(trimmed[36..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var count) && count >= options.Threshold)
                    return "This password has appeared in a data breach; choose a different one.";
            }
            return null;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            if (options.OnEventAsync is { } notify)
            {
                try { await notify(new("password_policy.check_unavailable") { Validator = "breached_password", FailedOpen = options.FailOpen, Error = "range API unavailable" }, cancellationToken).ConfigureAwait(false); }
                catch (Exception) when (!cancellationToken.IsCancellationRequested) { ProtectionLog.Unavailable(options.Logger, "audit", options.FailOpen); }
            }
            else ProtectionLog.Unavailable(options.Logger, "breached_password", options.FailOpen);
            return options.FailOpen ? null : "The password couldn't be checked against known breaches; try again.";
        }
    }
}
#pragma warning restore CA1031
internal static class ProtectionLog
{
    private static readonly Action<ILogger, string, bool, Exception?> Warn = LoggerMessage.Define<string, bool>(LogLevel.Warning, new EventId(8, "CheckUnavailable"), "{Check} unavailable, failOpen={FailOpen}");
    internal static void Unavailable(ILogger? logger, string check, bool failOpen)
    {
#pragma warning disable CA1031 // An optional logger cannot change the configured outage policy.
        try { if (logger is not null) Warn(logger, check, failOpen, null); } catch (Exception) { }
#pragma warning restore CA1031
    }
}
