using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Server response fields for an issued token. Credentials remain wrapped until the HTTP response is written.</summary>
/// <example><code>
/// static HttpResponseMessage Send(TokenResponse response) =&gt; response.ToHttpResponseMessage();
/// </code></example>
public sealed class TokenResponse
{
    internal TokenResponse(Secret accessToken, TokenScheme scheme)
    {
        AccessToken = accessToken;
        TokenType = scheme;
    }

    /// <summary>Required authorization scheme.</summary>
    public TokenScheme TokenType { get; }
    /// <summary>Issued access credential.</summary>
    public Secret AccessToken { get; }
    /// <summary>Remaining lifetime in rounded seconds when the response was prepared. Null for no expiry.</summary>
    public long? ExpiresIn { get; internal init; }
    /// <summary>Granted scope, omitted when empty.</summary>
    public Scope? Scope { get; internal init; }
    /// <summary>Refresh credential for a renewable grant.</summary>
    public Secret? RefreshToken { get; internal init; }
    /// <summary>Signed OpenID Connect identity credential, if issued.</summary>
    public Secret? IdToken { get; internal init; }
    /// <summary>Token type identifier returned by an exchange or extension grant.</summary>
    public string? IssuedTokenType { get; internal init; }

    /// <summary>Writes the credentials into a new non-cacheable JSON response. The caller owns the result.</summary>
    public HttpResponseMessage ToHttpResponseMessage()
    {
        var body = new JsonObject { ["token_type"] = TokenType == TokenScheme.DPoP ? "DPoP" : "Bearer", ["access_token"] = AccessToken.Expose() };
        if (ExpiresIn is { } seconds) body["expires_in"] = seconds;
        if (Scope != null) body["scope"] = Scope.ToString();
        if (RefreshToken is not null) body["refresh_token"] = RefreshToken.Expose();
        if (IdToken is not null) body["id_token"] = IdToken.Expose();
        if (IssuedTokenType != null) body["issued_token_type"] = IssuedTokenType;
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body.ToJsonString())) };
        response.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json;charset=UTF-8");
        response.Headers.CacheControl = new() { NoStore = true };
        response.Headers.Pragma.Add(new("no-cache"));
        return response;
    }
}
