using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>RFC 9068 issuance policy. Supply the keys also published by the authorization server.</summary>
/// <example><code>
/// static ITokenGenerator&lt;IClient, IUser&gt; Signed(JwtTokenGeneratorOptions&lt;IClient, IUser&gt; options) =&gt;
///     new JwtTokenGenerator&lt;IClient, IUser&gt;(options);
/// </code></example>
public sealed class JwtTokenGeneratorOptions<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Current signers and retired verification keys.</summary>
    public required SigningKeys SigningKeys { get; init; }
    /// <summary>Public issuer, preserving its exact spelling.</summary>
    public required Uri Issuer { get; init; }
    /// <summary>Default audience without a resource indicator. Otherwise defaults to the client ID.</summary>
    public string? Audience { get; init; }
    /// <summary>Maximum lifetime. An earlier storage deadline always wins.</summary>
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromSeconds(ProtocolDefaults.AccessTokenLifetime);
    /// <summary>Clock for the issuance instant.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Maximum signed token bytes.</summary>
    public int MaxTokenBytes { get; init; } = ProtocolDefaults.MaxAccessTokenBytes;
    /// <summary>Additional authorized user claims. Server-controlled fields always take precedence. Avoid nonce, at_hash, c_hash and s_hash because access token readers reject these ID token claims.</summary>
    public Func<TUser, Scope?, TClient, AuthenticationContext?, CancellationToken, Task<JsonObject>>? UserClaimsAsync { get; init; }
}

/// <summary>Signs JWT access tokens for registered clients. Opaque clients and all refresh credentials use random values. Offline verification cannot detect revocation.</summary>
/// <example><code>
/// static ITokenGenerator&lt;IClient, IUser&gt; Signed(JwtTokenGeneratorOptions&lt;IClient, IUser&gt; options) =&gt;
///     new JwtTokenGenerator&lt;IClient, IUser&gt;(options);
/// </code></example>
public sealed class JwtTokenGenerator<TClient, TUser> : ITokenGenerator<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    private static readonly UTF8Encoding Strict = new(false, true);
    private readonly JwtTokenGeneratorOptions<TClient, TUser> options;
    private readonly OpaqueTokenGenerator<TClient, TUser> opaque = new();

    /// <summary>Checks the issuer, key set, clock, whole-second lifetime and token budget.</summary>
    public JwtTokenGenerator(JwtTokenGeneratorOptions<TClient, TUser> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentNullException.ThrowIfNull(options.SigningKeys);
        if (options.Issuer == null || !EndpointHttp.Safe(options.Issuer, false) || options.Issuer.Query.Length != 0 ||
            options.Audience is { Length: 0 } || options.Lifetime <= TimeSpan.Zero || options.Lifetime.Ticks % TimeSpan.TicksPerSecond != 0 ||
            options.MaxTokenBytes < 1) throw new ArgumentException("Invalid JWT issuance options.", nameof(options));
        if (options.Audience != null) _ = Strict.GetByteCount(options.Audience);
        this.options = options;
    }

    /// <inheritdoc/>
    public Task<Secret> GenerateRefreshTokenAsync(RefreshTokenRequest<TClient, TUser> request, CancellationToken cancellationToken = default) =>
        opaque.GenerateRefreshTokenAsync(request, cancellationToken);

    /// <inheritdoc/>
    public async Task<Secret> GenerateAccessTokenAsync(AccessTokenRequest<TClient, TUser> request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var client = request.Client;
        if (client.AccessTokenFormat == AccessTokenFormat.Opaque) return await opaque.GenerateAccessTokenAsync(request, cancellationToken).ConfigureAwait(false);
        if (client.AccessTokenFormat != AccessTokenFormat.Jwt) throw new OAuth2Exception(ErrorCode.ServerError);
        if (request.Resource != null && !ResourceIndicator.IsValid(request.Resource)) throw new ArgumentException("Invalid resource.", nameof(request));
        var key = options.SigningKeys.Select(client.AccessTokenSignedResponseAlgorithm);
        var subject = Subjects.Resolve(client, request.User);
        var clientId = client.Id;
        var now = options.Clock.GetUtcNow().ToUnixTimeSeconds();
        var expiry = now + options.Lifetime.Ticks / TimeSpan.TicksPerSecond;
        var claims = new JsonObject();
        if (request.User != null && options.UserClaimsAsync != null)
        {
            var extra = await options.UserClaimsAsync(request.User, request.Scope, client, request.AuthenticationContext, cancellationToken).ConfigureAwait(false);
            foreach (var pair in extra)
                if (pair.Key is not ("iss" or "sub" or "client_id" or "aud" or "iat" or "exp" or "jti" or "scp" or "scope" or "act" or "cnf"))
                    claims.Add(pair.Key, pair.Value?.DeepClone());
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (client.Id != clientId || subject != Subjects.Resolve(client, request.User)) throw new OAuth2Exception(ErrorCode.ServerError);
        claims["iss"] = options.Issuer.OriginalString;
        claims["sub"] = subject;
        claims["client_id"] = clientId;
        claims["aud"] = request.Resource ?? options.Audience ?? clientId;
        claims["iat"] = now;
        claims["exp"] = Math.Min(expiry, request.ExpiresAt?.ToUnixTimeSeconds() ?? expiry);
        claims["jti"] = Guid.NewGuid().ToString("D");
        if (request.Scope is { Tokens.Count: > 0 } scope) claims["scope"] = scope.ToString();
        if (request.Extensions.Actor is { } actor) claims["act"] = AuthorizationServer<TClient, TUser>.Actor(actor);
        if (request.Extensions.Confirmation is { } proof) claims["cnf"] = new JsonObject { ["jkt"] = proof.Jkt };
        var token = key.Sign(claims, "at+jwt");
        if (token.Expose().Length > options.MaxTokenBytes) throw new OAuth2Exception(ErrorCode.ServerError, new() { Message = $"{key.Algorithm} access token uses {token.Expose().Length} bytes, exceeding the {options.MaxTokenBytes} byte limit." });
        return token;
    }
}
