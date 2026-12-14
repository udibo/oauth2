namespace Udibo.OAuth2;

/// <summary>A case-sensitive ErrorCode value preserving extension spellings.</summary>
/// <example><code>
/// static bool InvalidGrant(OAuth2Exception error) =&gt; error.Code == ErrorCode.InvalidGrant;
/// </code></example>
[System.Text.Json.Serialization.JsonConverter(typeof(ErrorCodeConverter))]
public readonly record struct ErrorCode
{
    private readonly string? value;
    private ErrorCode(string value) => this.value = value;

    /// <summary>Parses a nonempty RFC 6749 NQSCHAR string.</summary>
    public static ErrorCode Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length == 0 || text.Any(c => c is < ' ' or > '~' or '"' or '\\')) throw new FormatException("Invalid ErrorCode.");
        return new(text);
    }

    /// <summary>The <c>invalid_request</c> value.</summary>
    public static ErrorCode InvalidRequest { get; } = new("invalid_request");
    /// <summary>The <c>invalid_client</c> value.</summary>
    public static ErrorCode InvalidClient { get; } = new("invalid_client");
    /// <summary>The <c>invalid_grant</c> value.</summary>
    public static ErrorCode InvalidGrant { get; } = new("invalid_grant");
    /// <summary>The <c>unauthorized_client</c> value.</summary>
    public static ErrorCode UnauthorizedClient { get; } = new("unauthorized_client");
    /// <summary>The <c>unsupported_grant_type</c> value.</summary>
    public static ErrorCode UnsupportedGrantType { get; } = new("unsupported_grant_type");
    /// <summary>The <c>invalid_scope</c> value.</summary>
    public static ErrorCode InvalidScope { get; } = new("invalid_scope");
    /// <summary>The <c>access_denied</c> value.</summary>
    public static ErrorCode AccessDenied { get; } = new("access_denied");
    /// <summary>The <c>unsupported_response_type</c> value.</summary>
    public static ErrorCode UnsupportedResponseType { get; } = new("unsupported_response_type");
    /// <summary>The <c>server_error</c> value.</summary>
    public static ErrorCode ServerError { get; } = new("server_error");
    /// <summary>The <c>temporarily_unavailable</c> value.</summary>
    public static ErrorCode TemporarilyUnavailable { get; } = new("temporarily_unavailable");
    /// <summary>The <c>unsupported_token_type</c> value.</summary>
    public static ErrorCode UnsupportedTokenType { get; } = new("unsupported_token_type");
    /// <summary>The <c>invalid_token</c> value.</summary>
    public static ErrorCode InvalidToken { get; } = new("invalid_token");
    /// <summary>The <c>insufficient_scope</c> value.</summary>
    public static ErrorCode InsufficientScope { get; } = new("insufficient_scope");
    /// <summary>The <c>insufficient_permissions</c> value.</summary>
    public static ErrorCode InsufficientPermissions { get; } = new("insufficient_permissions");
    /// <summary>The <c>invalid_target</c> value.</summary>
    public static ErrorCode InvalidTarget { get; } = new("invalid_target");
    /// <summary>The <c>invalid_dpop_proof</c> value.</summary>
    public static ErrorCode InvalidDPoPProof { get; } = new("invalid_dpop_proof");
    /// <summary>The <c>use_dpop_nonce</c> value.</summary>
    public static ErrorCode UseDPoPNonce { get; } = new("use_dpop_nonce");
    /// <summary>The <c>authorization_pending</c> value.</summary>
    public static ErrorCode AuthorizationPending { get; } = new("authorization_pending");
    /// <summary>The <c>slow_down</c> value.</summary>
    public static ErrorCode SlowDown { get; } = new("slow_down");
    /// <summary>The <c>expired_token</c> value.</summary>
    public static ErrorCode ExpiredToken { get; } = new("expired_token");
    /// <summary>The <c>login_required</c> value.</summary>
    public static ErrorCode LoginRequired { get; } = new("login_required");
    /// <summary>The <c>consent_required</c> value.</summary>
    public static ErrorCode ConsentRequired { get; } = new("consent_required");
    /// <summary>The <c>interaction_required</c> value.</summary>
    public static ErrorCode InteractionRequired { get; } = new("interaction_required");
    /// <summary>The <c>account_selection_required</c> value.</summary>
    public static ErrorCode AccountSelectionRequired { get; } = new("account_selection_required");
    /// <summary>The <c>request_not_supported</c> value.</summary>
    public static ErrorCode RequestNotSupported { get; } = new("request_not_supported");
    /// <summary>The <c>request_uri_not_supported</c> value.</summary>
    public static ErrorCode RequestUriNotSupported { get; } = new("request_uri_not_supported");
    /// <summary>The <c>not_found</c> value.</summary>
    public static ErrorCode NotFound { get; } = new("not_found");
    internal (int Status, string Title)? Definition => value switch
    {
        "invalid_request" => (400, "Invalid Request"),
        "invalid_client" => (401, "Invalid Client"),
        "invalid_grant" => (400, "Invalid Grant"),
        "unauthorized_client" => (400, "Unauthorized Client"),
        "unsupported_grant_type" => (400, "Unsupported Grant Type"),
        "invalid_scope" => (400, "Invalid Scope"),
        "access_denied" => (401, "Access Denied"),
        "unsupported_response_type" => (400, "Unsupported Response Type"),
        "server_error" => (500, "Server Error"),
        "temporarily_unavailable" => (503, "Temporarily Unavailable"),
        "unsupported_token_type" => (400, "Unsupported Token Type"),
        "invalid_token" => (401, "Invalid Token"),
        "insufficient_scope" => (403, "Insufficient Scope"),
        "insufficient_permissions" => (403, "Insufficient Permissions"),
        "invalid_target" => (400, "Invalid Target"),
        "invalid_dpop_proof" => (400, "Invalid DPoP Proof"),
        "use_dpop_nonce" => (400, "Use DPoP Nonce"),
        "authorization_pending" => (400, "Authorization Pending"),
        "slow_down" => (400, "Slow Down"),
        "expired_token" => (400, "Expired Token"),
        "login_required" => (400, "Login Required"),
        "consent_required" => (400, "Consent Required"),
        "interaction_required" => (400, "Interaction Required"),
        "account_selection_required" => (400, "Account Selection Required"),
        "request_not_supported" => (400, "Request Not Supported"),
        "request_uri_not_supported" => (400, "Request URI Not Supported"),
        "not_found" => (404, "Not Found"),
        _ => null
    };
    /// <summary>Whether the library names this value.</summary>
    public bool IsKnown => Definition.HasValue;
    /// <summary>Returns the original spelling or an empty string for the default value.</summary>
    public override string ToString() => value ?? string.Empty;
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1812", Justification = "Constructed through JsonConverterAttribute.")]
internal sealed class ErrorCodeConverter() : WireConverter<ErrorCode>(ErrorCode.Parse);
