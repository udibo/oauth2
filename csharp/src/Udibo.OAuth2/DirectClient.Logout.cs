using System.Text;
using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>Verified provider subject or session and the replay key for a back-channel logout.</summary>
/// <example><code>
/// static bool SessionSpecific(LogoutTokenSubject value) =&gt; value.SessionId is not null;
/// </code></example>
public sealed class LogoutTokenSubject
{
    /// <summary>Supply verified identifiers and the replay deadline including any accepted clock tolerance.</summary>
    public LogoutTokenSubject(string? sub, string? sid, string jti, DateTimeOffset expiresAt)
    {
        ArgumentException.ThrowIfNullOrEmpty(jti);
        if (sub == null && sid == null || sub is "" || sid is "") throw new ArgumentException("Expected a provider session or subject.");
        Subject = sub;
        SessionId = sid == null ? null : new(sid);
        TokenId = jti;
        ExpiresAt = expiresAt;
    }
    /// <summary>Provider subject. Never substitute a local account identifier.</summary>
    public string? Subject { get; }
    /// <summary>Provider session identifier, if the request targets one session.</summary>
    public Secret? SessionId { get; }
    /// <summary>Unique token identifier within this issuer.</summary>
    public string TokenId { get; }
    /// <summary>Keep the replay record through this deadline, including skew.</summary>
    public DateTimeOffset ExpiresAt { get; }
}

public sealed partial class DirectClient
{
    /// <summary>Verify an OpenID back-channel logout JWT without modifying local state. Before ending sessions, atomically
    /// record the issuer and token identifier until expiry and refuse duplicates. Match every supplied identifier.</summary>
    public async Task<LogoutTokenSubject> VerifyLogoutTokenAsync(Secret logoutToken, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(logoutToken);
        var (endpoints, metadata) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var claims = await VerifyIdentityAsync(logoutToken, endpoints, metadata, null, true, false, cancellationToken).ConfigureAwait(false);
        static UpstreamOAuth2Exception Invalid() => EndpointHttp.Invalid("The logout token did not verify.");
        string? Field(string name) => !claims.TryGetProperty(name, out var field) ? null :
            field.ValueKind == JsonValueKind.String && field.GetString() is { Length: > 0 } value ? value : throw Invalid();
        var sub = Field("sub");
        var sid = Field("sid");
        var jti = Field("jti") ?? throw Invalid();
        if (sid == Secret.Placeholder || sub == null && sid == null || claims.TryGetProperty("nonce", out _) ||
            !claims.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Object ||
            !events.TryGetProperty("http://schemas.openid.net/event/backchannel-logout", out var item) || item.ValueKind != JsonValueKind.Object)
            throw Invalid();
        var expiry = Math.Ceiling(claims.GetProperty("exp").GetDouble()) + ProtocolDefaults.IdTokenClockTolerance;
        if (!double.IsFinite(expiry) || expiry > DateTimeOffset.MaxValue.ToUnixTimeSeconds() || expiry < DateTimeOffset.MinValue.ToUnixTimeSeconds()) throw Invalid();
        return new(sub, sid, jti, DateTimeOffset.FromUnixTimeSeconds((long)expiry));
    }

    /// <summary>Clear this session and attempt to revoke its refresh credential. Returns a confidential end-session
    /// redirect when the issuer offers one. Only supply a trusted registered post-logout URI.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Reads are best effort. Always clear local stores and propagate cleanup failures.")]
    public async Task<Secret?> LogoutAsync(Uri? returnTo = null, CancellationToken cancellationToken = default)
    {
        if (returnTo != null && !EndpointHttp.Safe(returnTo, options.AllowInsecureEndpoints)) throw new ArgumentException("Invalid logout redirect.", nameof(returnTo));
        cancellationToken.ThrowIfCancellationRequested();
        Secret? credential = null, identity = null;
        try
        {
            await SerializeAsync(async () =>
            {
                Volatile.Write(ref committed, Interlocked.Increment(ref started));
                Interlocked.Increment(ref version);
                try { credential = await refresh.GetAsync(CancellationToken.None).ConfigureAwait(false); }
                catch (Exception) { /* Local cleanup must still run. */ }
                try { identity = (await tokens.GetAsync(CancellationToken.None).ConfigureAwait(false))?.IdToken; }
                catch (Exception) { /* Missing hints do not prevent logout. */ }
                try { await tokens.ClearAsync(CancellationToken.None).ConfigureAwait(false); }
                finally
                {
                    try { await refresh.ClearAsync(CancellationToken.None).ConfigureAwait(false); }
                    finally { await pending.ClearAsync(CancellationToken.None).ConfigureAwait(false); }
                }
                return true;
            }, cancellationToken).ConfigureAwait(false);
            Notify(new ClientEventArgs.LoggedOut(LogoutReason.User));
        }
        finally
        {
            if (credential is not null)
            {
                try
                {
                    var (endpoints, _) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
                    if (endpoints.Revocation is null)
                        System.Diagnostics.Trace.TraceWarning("Skipped refresh token revocation during sign-out: no revocation endpoint");
                    else
                        await RevokeAsync(credential, TokenTypeHint.RefreshToken, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception error) when (error is not OperationCanceledException canceled || !cancellationToken.IsCancellationRequested || canceled.CancellationToken != cancellationToken) { /* Local logout is final. */ }
            }
        }
        cancellationToken.ThrowIfCancellationRequested();
        return await EndSessionAsync(identity, returnTo, false, cancellationToken).ConfigureAwait(false);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Provider logout discovery is optional after successful local logout.")]
    internal async Task<Secret?> EndSessionAsync(Secret? identity, Uri? returnTo, bool includeClient, CancellationToken cancellationToken)
    {
        Uri? endpoint;
        try { endpoint = (await ResolveAsync(cancellationToken).ConfigureAwait(false)).Endpoints.EndSession; }
        catch (Exception error) when (error is not OperationCanceledException canceled || !cancellationToken.IsCancellationRequested || canceled.CancellationToken != cancellationToken) { return null; }
        if (endpoint == null) return null;
        var fields = new List<KeyValuePair<string, string>>();
        if (endpoint.Query.Length > 1)
            foreach (var pair in ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(endpoint.Query[1..])))
                if (pair.Key is not ("id_token_hint" or "post_logout_redirect_uri") && (!includeClient || pair.Key != "client_id")) fields.Add(pair);
        if (includeClient) fields.Add(new("client_id", options.ClientId));
        if (identity is not null) fields.Add(new("id_token_hint", identity.Expose()));
        if (returnTo != null) fields.Add(new("post_logout_redirect_uri", returnTo.OriginalString));
        using var form = new FormUrlEncodedContent(fields);
        return new(new UriBuilder(endpoint) { Query = await form.ReadAsStringAsync(cancellationToken).ConfigureAwait(false) }.Uri.AbsoluteUri);
    }
}
