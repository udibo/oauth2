using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Sample claims and per-token limits for a client registration check.</summary>
/// <example><code>
/// static ClientTokenSizes Measure(IClient client, ClientTokenSizeOptions options) =&gt;
///     ClientTokenSizes.Check(client, options);
/// </code></example>
public sealed record ClientTokenSizeOptions
{
    /// <summary>Signing keys used by the authorization server.</summary>
    public required SigningKeys SigningKeys { get; init; }
    /// <summary>Exact issuer included in both payloads.</summary>
    public required Uri Issuer { get; init; }
    /// <summary>Time source for representative issuance and expiry timestamps.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Include an ID token in the estimate.</summary>
    public bool IncludeIdToken { get; init; } = true;
    /// <summary>Additional representative ID token claims.</summary>
    public JsonObject? IdTokenClaims { get; init; }
    /// <summary>Additional representative access token claims.</summary>
    public JsonObject? AccessTokenClaims { get; init; }
    /// <summary>Representative subject. Defaults to a UUID-sized identifier.</summary>
    public string? Subject { get; init; }
    /// <summary>Access token audience. Defaults to the registered client identifier.</summary>
    public string? Audience { get; init; }
    /// <summary>Representative access token scope.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Largest acceptable compact ID token, in bytes.</summary>
    public int MaxIdTokenBytes { get; init; } = ProtocolDefaults.MaxIdTokenBytes;
    /// <summary>Largest acceptable compact JWT access token, in bytes.</summary>
    public int MaxAccessTokenBytes { get; init; } = ProtocolDefaults.MaxAccessTokenBytes;
}

/// <summary>Size of a representative signed token.</summary>
/// <param name="Algorithm">JOSE signing algorithm.</param>
/// <param name="Bytes">Compact encoding length, including the signature.</param>
/// <example><code>
/// static bool Fits(TokenSize size, int budget) =&gt; size.Bytes &lt;= budget;
/// </code></example>
public sealed record TokenSize(string Algorithm, int Bytes);

/// <summary>Estimated sizes for the signed credentials issued to one client.</summary>
/// <param name="IdToken">ID token estimate, omitted when disabled.</param>
/// <param name="AccessToken">JWT access token estimate, omitted for opaque access tokens.</param>
/// <example><code>
/// static ClientTokenSizes Measure(IClient client, ClientTokenSizeOptions options) =&gt;
///     ClientTokenSizes.Check(client, options);
/// </code></example>
public sealed record ClientTokenSizes(TokenSize? IdToken, TokenSize? AccessToken)
{
    /// <summary>Validate a client registration against the configured byte limits without minting tokens.
    /// The estimate includes a 43-character nonce and auth_time on the ID token and a DPoP thumbprint
    /// on the access token. Supply representative claims because larger values increase the actual size.
    /// The issuer still enforces both limits against actual claims during issuance.</summary>
    /// <exception cref="InvalidOperationException">A requested signing key is missing or a representative token exceeds its budget.</exception>
    public static ClientTokenSizes Check(IClient client, ClientTokenSizeOptions options)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.SigningKeys);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentNullException.ThrowIfNull(options.Issuer);
        if (!EndpointHttp.Safe(options.Issuer, false) || options.Issuer.Query.Length != 0) throw new ArgumentException("Expected an issuer URI.", nameof(options));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxIdTokenBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxAccessTokenBytes);
        const string identifier = "00000000-0000-0000-0000-000000000000";
        string placeholder = new('x', 43);
        long now = options.Clock.GetUtcNow().ToUnixTimeSeconds();
        JsonObject Payload(JsonObject? extra, bool isIdentity)
        {
            var claims = new JsonObject();
            if (extra != null)
                foreach (var (name, value) in extra) claims[name] = value?.DeepClone();
            claims["iss"] = options.Issuer.OriginalString;
            claims["iat"] = now;
            claims["exp"] = now + 3600;
            claims["aud"] = client.Id;
            if (!isIdentity || !claims.ContainsKey("sub")) claims["sub"] = options.Subject ?? identifier;
            return claims;
        }
        TokenSize Measure(SigningAlgorithm? algorithm, JsonObject claims, bool isIdentity)
        {
            string kind = isIdentity ? "ID token" : "access token";
            int budget = isIdentity ? options.MaxIdTokenBytes : options.MaxAccessTokenBytes;
            string limit = isIdentity ? nameof(options.MaxIdTokenBytes) : nameof(options.MaxAccessTokenBytes);
            SigningKey key;
            try { key = options.SigningKeys.Select(algorithm); }
            catch (OAuth2Exception error) when (algorithm.HasValue)
            {
                throw new InvalidOperationException($"Client {client.Id} requires a current {SigningKeys.Name(algorithm.Value)} signing key for its {kind}.", error);
            }
            int bytes = key.CompactLength(claims, isIdentity ? "JWT" : "at+jwt");
            if (bytes > budget) throw new InvalidOperationException($"The {key.Algorithm} {kind} estimate for client {client.Id} is {bytes} bytes, exceeding {limit} ({budget} bytes).");
            return new(key.Algorithm, bytes);
        }

        TokenSize? identity = null;
        if (options.IncludeIdToken)
        {
            var claims = Payload(options.IdTokenClaims, true);
            claims["nonce"] = placeholder;
            claims["auth_time"] = now;
            identity = Measure(client.IdTokenSignedResponseAlgorithm, claims, true);
        }
        if (client.AccessTokenFormat == AccessTokenFormat.Opaque) return new(identity, null);
        if (client.AccessTokenFormat != AccessTokenFormat.Jwt) throw new ArgumentException("Unknown access token format.", nameof(client));
        var access = Payload(options.AccessTokenClaims, false);
        access["client_id"] = client.Id;
        access["aud"] = options.Audience ?? client.Id;
        access["jti"] = identifier;
        access["cnf"] = new JsonObject { ["jkt"] = placeholder };
        if (options.Scope?.ToString() is { Length: > 0 } scope) access["scope"] = scope;
        return new(identity, Measure(client.AccessTokenSignedResponseAlgorithm, access, false));
    }
}
