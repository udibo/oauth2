using System.Net;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

public sealed partial class AuthorizationServer<TClient, TUser>
{
    /// <summary>Prepares an ID token from a trusted issued token and its resolved services. Returns null when OpenID Connect does not apply.</summary>
    public Task<Secret?> MintIdTokenAsync(Token<TClient, TUser> token, AuthorizationServices<TClient, TUser> services, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(services);
        cancellationToken.ThrowIfCancellationRequested();
        services.Validate(options.ProofVerifier != null, options.AuthorizationCode != null, options.RefreshToken != null, options.RequireOidc);
        return PrepareAsync(services, token, token.Nonce, false, cancellationToken);
    }

    private async Task<Secret> SignIdAsync(SigningKeys keys, Uri issuer, Token<TClient, TUser> token, CancellationToken cancellationToken)
    {
        var key = keys.Select(token.Client.IdTokenSignedResponseAlgorithm);
        var now = options.Clock.GetUtcNow().ToUnixTimeSeconds();
        var claims = await ClaimsAsync(token.User!, token, cancellationToken).ConfigureAwait(false);
        claims["iss"] = issuer.OriginalString;
        claims["aud"] = token.Client.Id;
        claims["iat"] = now;
        claims["exp"] = now + 3600;
        if (!string.IsNullOrEmpty(token.Nonce)) claims["nonce"] = token.Nonce;
        else claims.Remove("nonce");
        if (token.AuthenticationContext?.AuthTime is { } at) claims["auth_time"] = at.ToUnixTimeSeconds();
        else claims.Remove("auth_time");
        if (token.AuthenticationContext?.Acr is { } acr) claims["acr"] = acr;
        else claims.Remove("acr");
        return key.Sign(claims, "JWT");
    }

    private static HttpResponseMessage Document(JsonObject document, string caching)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(System.Text.Encoding.UTF8.GetBytes(document.ToJsonString())) };
        response.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json;charset=UTF-8");
        response.Headers.TryAddWithoutValidation("Cache-Control", caching);
        return response;
    }

    /// <summary>Returns the public verification set for the resolved issuer. Private key fields are never published.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "The endpoint boundary maps errors and propagates cancellation.")]
    public async Task<HttpResponseMessage> HandleJwksRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.Method != HttpMethod.Get)
        {
            var refused = new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
            refused.Content.Headers.Allow.Add("GET");
            return refused;
        }
        try
        {
            var services = await ResolveAsync(request, cancellationToken).ConfigureAwait(false);
            var keys = services.SigningKeys ?? throw new OAuth2Exception(ErrorCode.NotFound, new() { Message = "OIDC issuance is not enabled" });
            var entries = new JsonArray();
            foreach (var key in keys.PublicKeys) entries.Add(JsonNode.Parse(key.GetRawText()));
            return Document(new() { ["keys"] = entries }, ProtocolDefaults.JwksCacheControl);
        }
        catch (Exception error)
        {
            var mapped = OAuth2Exception.FromException(error, cancellationToken);
            if (mapped.Status >= 500) options.Report(LogFailure, error);
            return mapped.ToOAuth2Response();
        }
    }
}
