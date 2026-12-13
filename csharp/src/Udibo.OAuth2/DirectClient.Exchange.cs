using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>Verified credentials for caller-owned storage. No session has been written.</summary>
/// <example><code>
/// static TokenBundle Issued(ExchangeResult result) =&gt; result.Tokens;
/// </code></example>
public sealed class ExchangeResult
{
    internal ExchangeResult(PendingTokens result, AuthRequestRecord? request, string? returnTo)
    {
        Tokens = result.Bundle();
        RefreshToken = result.Refresh;
        Raw = result.Raw ?? throw new InvalidOperationException();
        ReturnTo = returnTo;
        MaxAge = request?.MaxAge ?? default;
        ScopeForwarded = request?.ScopeForwarded;
        ReplacesSession = request?.ReplacesSession;
    }

    /// <summary>Checked token bundle, excluding refresh material.</summary>
    public TokenBundle Tokens { get; }
    /// <summary>New refresh credential, absent if the issuer did not return one.</summary>
    public Secret? RefreshToken { get; }
    /// <summary>Original token response JSON, including secrets and issuer extensions. Never log this value.</summary>
    public Secret Raw { get; }
    /// <summary>Validated local destination associated with the sign-in.</summary>
    public string? ReturnTo { get; }
    /// <summary>Authentication age constraint recorded at login.</summary>
    public Presence<long> MaxAge { get; }
    /// <summary>Whether the requested scope came from browser parameters.</summary>
    public bool? ScopeForwarded { get; }
    /// <summary>Session to retire once its replacement is durably installed.</summary>
    public Secret? ReplacesSession { get; }
}

public sealed partial class DirectClient
{
    private Task<PendingTokens> RedeemAsync(Secret code, AuthRequestRecord request, AuthorizationServerEndpoints endpoints,
        JsonElement? metadata, CancellationToken cancellationToken)
    {
        var grant = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code.Expose(),
            ["code_verifier"] = request.CodeVerifier.Expose()
        };
        if (callbackUri is { } redirect) grant.Add("redirect_uri", redirect.OriginalString);
        return ExchangeAsync(grant, endpoints, metadata, request.MaxAge.IsPresent ? request.MaxAge : options.LegacyMaxAge, null, cancellationToken);
    }

    /// <summary>Consume pending state and redeem a code without installing a session. First validate
    /// the callback with VerifyAuthorizationResponseIssuerAsync and reject duplicate parameters.
    /// Prefer HandleAuthorizationCallbackAsync when the client owns token storage.</summary>
    public async Task<ExchangeResult> ExchangeAuthorizationCodeAsync(Secret code, string state, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentException.ThrowIfNullOrEmpty(state);
        if (code.Expose() is "" or Secret.Placeholder) throw InvalidResponse();
        cancellationToken.ThrowIfCancellationRequested();
        var request = await pending.TakeAsync(RequestKey(state), cancellationToken).ConfigureAwait(false);
        if (request == null || !request.IsLive(options.Clock, options.AuthRequestLifetime) || !Pkce.IsValidVerifier(request.CodeVerifier.Expose())) throw InvalidSession();
        var (endpoints, metadata) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var result = await RedeemAsync(code, request, endpoints, metadata, cancellationToken).ConfigureAwait(false);
        return new(result, request, request.ReturnTo == null ? null : RedirectUris.SafeReturnTo(request.ReturnTo, options.DefaultReturnTo, options.MaxReturnToLength));
    }

    /// <summary>Redeem a refresh credential without reading or writing the client's token stores.
    /// Supply the previously verified ID token to enforce issuer and subject continuity. Serialize
    /// concurrent refreshes in the session store and retain the old refresh credential if none is returned.</summary>
    public async Task<ExchangeResult> ExchangeRefreshTokenAsync(Secret refreshToken, Secret? idToken = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(refreshToken);
        if (refreshToken.Expose() is "" or Secret.Placeholder) throw InvalidSession();
        cancellationToken.ThrowIfCancellationRequested();
        var original = OriginalClaims(idToken);
        var (endpoints, metadata) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var grant = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken.Expose()
        };
        var result = await ExchangeAsync(grant, endpoints, metadata, default, original, cancellationToken).ConfigureAwait(false);
        return new(result, null, null);
    }
}
