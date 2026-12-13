using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>Display state for a direct client. End the session through LogoutAsync.
/// Use the resource server for access decisions.</summary>
/// <example><code>
/// static bool SignedIn(ClientSessionState value) =&gt; value.IsAuthenticated;
/// </code></example>
public sealed class ClientSessionState
{
    internal ClientSessionState(bool authenticated, JsonElement? user, long? seconds)
    {
        IsAuthenticated = authenticated;
        User = user;
        SessionExpiresIn = seconds;
    }

    /// <summary>Whether an active or renewable session exists.</summary>
    public bool IsAuthenticated { get; }
    /// <summary>Previously verified identity or UserInfo claims when available.</summary>
    public JsonElement? User { get; }
    /// <summary>Rounded seconds left on the access credential, zero when renewal is due.</summary>
    public long? SessionExpiresIn { get; }
}

/// <summary>Credentials for one outbound request. Never log or reuse the proof.</summary>
/// <example><code>
/// static bool HasProof(ClientAuthorizationHeaders value) =&gt; value.DPoP is not null;
/// </code></example>
public sealed class ClientAuthorizationHeaders
{
    internal ClientAuthorizationHeaders(Secret authorization, Secret? proof)
    {
        Authorization = authorization;
        DPoP = proof;
    }

    /// <summary>Complete Authorization field, including the scheme.</summary>
    public Secret Authorization { get; }
    /// <summary>DPoP header for the requested method and URI, when bound.</summary>
    public Secret? DPoP { get; }
}

public sealed partial class DirectClient
{
    private static readonly ClientSessionState SignedOut = new(false, null, null);

    private async Task<TokenBundle> CurrentAsync(CancellationToken ct)
    {
        var snapshot = await SerializeAsync(async () => (Bundle: await tokens.GetAsync(ct).ConfigureAwait(false), Version: Volatile.Read(ref version)), ct).ConfigureAwait(false);
        if (snapshot.Bundle is { } bundle && (bundle.AccessTokenExpiresAt is not { } end || end - options.Clock.GetUtcNow() > TimeSpan.FromSeconds(30))) return bundle;
        return await RefreshSessionAsync(null, snapshot.Version, ct).ConfigureAwait(false);
    }

    /// <summary>Return the current access token, refreshing if less than or exactly thirty seconds remain.</summary>
    public async Task<Secret> GetAccessTokenAsync(CancellationToken cancellationToken = default) =>
        (await CurrentAsync(cancellationToken).ConfigureAwait(false)).AccessToken;

    /// <summary>Prepare credentials for a single request to a trusted API. SendAsync also handles nonce retries.</summary>
    public async Task<ClientAuthorizationHeaders> GetAuthorizationHeadersAsync(HttpMethod method, Uri uri, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(uri);
        if (!EndpointHttp.Safe(uri, options.AllowInsecureEndpoints)) throw new ArgumentException("Expected an absolute resource URL.", nameof(uri));
        var bundle = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        var credential = bundle.AccessToken;
        if (credential.Expose().Any(c => c < '!' || c > '~')) throw EndpointHttp.Invalid("Invalid authorization credential.");
        Secret? proof = null;
        if (bundle.TokenType == TokenScheme.DPoP)
        {
            var key = options.ProofKey ?? throw InvalidSession();
            string? nonce;
            lock (gate) nonce = resourceNonces.GetValueOrDefault(uri.GetLeftPart(UriPartial.Authority));
            proof = key.CreateProof(new(method, uri) { AccessToken = credential }, nonce);
        }
        return new(new(bundle.TokenType.ToString() + " " + credential.Expose()), proof);
    }

    /// <summary>Read profile data from previously verified ID claims or a configured UserInfo endpoint.</summary>
    public async Task<JsonElement?> GetUserAsync(CancellationToken cancellationToken = default)
    {
        var snapshot = await SerializeAsync(async () => (Bundle: await tokens.GetAsync(cancellationToken).ConfigureAwait(false),
            Version: Volatile.Read(ref version)), cancellationToken).ConfigureAwait(false);
        return await ProfileAsync(snapshot.Bundle, snapshot.Version, cancellationToken).ConfigureAwait(false);
    }

    private async Task<JsonElement?> ProfileAsync(TokenBundle? bundle, long expected, CancellationToken ct)
    {
        if (bundle == null) return null;
        var profile = OriginalClaims(bundle.IdToken);
        if (profile == null && options.Endpoints?.UserInfo != null)
            profile = await GetUserInfoAsync(ct).ConfigureAwait(false);
        if (expected != Volatile.Read(ref version)) throw InvalidSession();
        return profile;
    }

    /// <summary>Read session display state. Resolution failures report a Failed event and signed-out state.</summary>
    public Task<ClientSessionState> GetSessionAsync(CancellationToken cancellationToken = default) => SessionAsync(false, cancellationToken);

    /// <summary>Attempt renewal, retaining the current display state after a temporary failure.</summary>
    public Task<ClientSessionState> RenewSessionAsync(CancellationToken cancellationToken = default) => SessionAsync(true, cancellationToken);

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Session display fails closed. Explicit credential APIs propagate failures.")]
    private async Task<ClientSessionState> SessionAsync(bool renew, CancellationToken ct)
    {
        if (renew)
        {
            try { await RefreshSessionAsync(null, null, ct, quiet: true).ConfigureAwait(false); }
            catch (Exception) { ct.ThrowIfCancellationRequested(); }
        }
        try
        {
            var snapshot = await SerializeAsync(async () => (Bundle: await tokens.GetAsync(ct).ConfigureAwait(false),
                Refresh: await refresh.GetAsync(ct).ConfigureAwait(false), Version: Volatile.Read(ref version)), ct).ConfigureAwait(false);
            bool renewable = snapshot.Refresh is { } held && held.Expose().Length != 0;
            if (snapshot.Bundle is not { } bundle) return renewable ? new(true, null, 0) : SignedOut;
            long? seconds = bundle.AccessTokenExpiresAt is { } end
                ? Math.Max(0, (long)Math.Round((end - options.Clock.GetUtcNow()).TotalSeconds, MidpointRounding.AwayFromZero)) : null;
            if (seconds == 0 && !renewable) return SignedOut;
            var user = await ProfileAsync(bundle, snapshot.Version, ct).ConfigureAwait(false);
            return new(true, user, seconds);
        }
        catch (Exception error)
        {
            ct.ThrowIfCancellationRequested();
            if (!renew) Notify(new ClientEventArgs.Failed(error));
            return SignedOut;
        }
    }
}
