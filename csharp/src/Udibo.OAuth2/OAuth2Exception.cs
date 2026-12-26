using System.Runtime.ExceptionServices;
using System.Text.Json.Nodes;
using Udibo.HttpError;

namespace Udibo.OAuth2;

/// <summary>Additional data for a locally generated OAuth error.</summary>
/// <example><code>
/// static OAuth2Exception MissingScope() =&gt;
///     new(ErrorCode.InvalidScope, new OAuth2ErrorOptions { Message = "A scope is required." });
/// </code></example>
public sealed class OAuth2ErrorOptions
{
    internal bool DeviceDenied { get; init; }
    internal bool UnauthorizedProof { get; init; }
    internal bool OversizedRequest { get; init; }
    /// <summary>Diagnostic message, public for client errors only.</summary>
    public string? Message { get; init; }
    /// <summary>Public error documentation URI.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1056", Justification = "Preserve the exact protocol spelling without URI normalization.")]
    public string? ErrorUri { get; init; }
    /// <summary>Public Problem Details extensions.</summary>
    public JsonObject? Extensions { get; init; }
    /// <summary>Candidate response fields. Only fields allowed for this error survive.</summary>
    public IEnumerable<KeyValuePair<string, string>>? Headers { get; init; }
    /// <summary>Unexposed diagnostic exception.</summary>
    public Exception? Cause { get; init; }
}

/// <summary>A local OAuth error that can be rendered as RFC 6749 JSON or Problem Details.</summary>
/// <example><code>
/// static bool InvalidGrant(OAuth2Exception error) =&gt; error.Code == ErrorCode.InvalidGrant;
/// </code></example>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032", Justification = "An OAuth error requires a code and an upstream error can only originate in the client.")]
public sealed class OAuth2Exception : HttpErrorException
{
    /// <summary>Creates a local response error. Only server-defined codes are accepted.</summary>
    public OAuth2Exception(ErrorCode code, OAuth2ErrorOptions? options = null) : base(Build(code, options))
    {
        Code = code;
        ErrorUri = string.IsNullOrEmpty(options?.ErrorUri) ? null : options.ErrorUri;
    }

    /// <summary>Protocol error code.</summary>
    public ErrorCode Code { get; }
    /// <summary>Public documentation URI, if supplied.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1056", Justification = "Preserve the exact protocol spelling without URI normalization.")]
    public string? ErrorUri { get; }

    private static HttpErrorOptions Build(ErrorCode code, OAuth2ErrorOptions? options)
    {
        var definition = code.Definition ?? throw new ArgumentException("Unknown local error code.", nameof(code));
        var members = new JsonObject();
        if (options?.Extensions is { } extensions)
        {
            foreach (var (name, value) in extensions)
            {
                if (name is "error" or "error_description" or "error_uri")
                    throw new ArgumentException("Reserved OAuth member.", nameof(options));
                members.Add(name, value?.DeepClone());
            }
        }
        members.Add("error", code.ToString());
        if (!string.IsNullOrEmpty(options?.ErrorUri)) members.Add("error_uri", options.ErrorUri);
        return new()
        {
            Status = options?.DeviceDenied == true ? 400 : options?.OversizedRequest == true ? 413 : options?.UnauthorizedProof == true ? 401 : definition.Status,
            Title = definition.Title,
            Type = options?.ErrorUri,
            Message = options?.Message,
            Cause = options?.Cause,
            Extensions = members,
            Headers = options?.Headers?.Where(h => Allows(code, h.Key))
        };
    }

    private static bool Allows(ErrorCode code, string name) =>
        name.Equals("cache-control", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("pragma", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("www-authenticate", StringComparison.OrdinalIgnoreCase) ||
        (code == ErrorCode.TemporarilyUnavailable && name.Equals("retry-after", StringComparison.OrdinalIgnoreCase)) ||
        (code == ErrorCode.UseDPoPNonce && name.Equals("dpop-nonce", StringComparison.OrdinalIgnoreCase));

    /// <summary>Converts the outermost caught exception only. Propagates request cancellation.</summary>
    public static OAuth2Exception FromException(Exception exception, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(exception);
        if (exception is OperationCanceledException canceled && cancellationToken.IsCancellationRequested &&
            canceled.CancellationToken == cancellationToken)
            ExceptionDispatchInfo.Throw(exception);
        return exception as OAuth2Exception ?? new(ErrorCode.ServerError, new() { Cause = exception });
    }

    /// <summary>Returns the public RFC 6749 JSON response for the caller to dispose.</summary>
    public HttpResponseMessage ToOAuth2Response()
    {
        var body = new JsonObject { ["error"] = Code.ToString(), ["error_description"] = Detail };
        if (ErrorUri != null) body.Add("error_uri", ErrorUri);
        var response = new HttpResponseMessage((System.Net.HttpStatusCode)Status)
        {
            Content = new ByteArrayContent(System.Text.Encoding.UTF8.GetBytes(body.ToJsonString()))
        };
        response.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json;charset=UTF-8");
        foreach (var (name, value) in Headers)
            if (name != "content-type") response.Headers.TryAddWithoutValidation(name, value);
        return response;
    }
}

/// <summary>Describes a failed upstream exchange. Its data is untrusted and never relayed to callers.</summary>
/// <example><code>
/// static ErrorCode ProviderCode(UpstreamOAuth2Exception error) =&gt; error.Code;
/// </code></example>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032", Justification = "An OAuth error requires a code and an upstream error can only originate in the client.")]
public sealed class UpstreamOAuth2Exception : Exception
{
    /// <summary>HTTP status of a refused permission check.</summary>
    public int? UpstreamStatus { get; internal init; }
    /// <summary>Short error identifier returned by the check endpoint.</summary>
    public string? UpstreamCode { get; internal init; }
    /// <summary>A single numeric Retry-After delay, in seconds.</summary>
    public int? RetryAfterSeconds { get; internal init; }

    internal bool RequiresFreshLogin { get; init; }
    internal UpstreamOAuth2Exception(ErrorCode code, string? message, string? errorUri, Exception? cause)
        : base(message, cause)
    {
        Code = code;
        ErrorUri = errorUri;
    }
    /// <summary>Code reported or inferred by the client.</summary>
    public ErrorCode Code { get; }
    /// <summary>Untrusted documentation URI from the upstream, if present.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1056", Justification = "Preserve the exact protocol spelling without URI normalization.")]
    public string? ErrorUri { get; }
}
