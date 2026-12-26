namespace Udibo.OAuth2;

/// <summary>Refresh grant with atomic rotation and family-wide replay detection.</summary>
/// <example><code>
/// static bool Enabled(AuthorizationServerOptions&lt;IClient, IUser&gt; options) =&gt; options.RefreshToken is not null;
/// </code></example>
public sealed class RefreshTokenGrant
{
    private readonly TimeSpan grace;
    /// <summary>Honor a resource already bound to this refresh credential. Defaults to refusing bound credentials.</summary>
    public bool ResourceIndicators { get; init; }
    /// <summary>During this interval a rotated credential is refused without revoking its live successor. Defaults to zero. Enabling this can hide theft.</summary>
    public TimeSpan ReplayGrace
    {
        get => grace;
        init => grace = value < TimeSpan.Zero ? throw new ArgumentOutOfRangeException(nameof(value)) : value;
    }
}

/// <summary>Notification following replay of a consumed refresh credential by its original client.</summary>
/// <param name="FamilyId">Identifier of the affected rotation chain.</param>
/// <param name="Client">Registration that owned the credential.</param>
/// <param name="User">User associated with the session.</param>
/// <param name="FamilyRevoked">Whether any live member was revoked.</param>
/// <example><code>
/// static string Application(TokenReuseEvent&lt;IClient, IUser&gt; reuse) =&gt; reuse.Client.Id;
/// </code></example>
public sealed record TokenReuseEvent<TClient, TUser>(string FamilyId, TClient Client, TUser? User, bool FamilyRevoked)
    where TClient : class, IClient where TUser : class, IUser;

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private async Task<bool> InGraceAsync(IRefreshTokenStore<TClient, TUser> store, RefreshToken<TClient, TUser> replayed, string family, CancellationToken cancellationToken)
    {
        var grace = options.RefreshToken!.ReplayGrace;
        if (grace == TimeSpan.Zero || replayed.RotatedAt is not { } at) return false;
        var elapsed = options.Clock.GetUtcNow() - at;
        var tolerance = TimeSpan.FromMinutes(5);
        return elapsed >= -tolerance && elapsed - tolerance <= grace &&
            await store.IsWithinReplayGraceAsync(replayed, grace, cancellationToken).ConfigureAwait(false) &&
            await store.HasLiveRefreshTokenAsync(family, cancellationToken).ConfigureAwait(false);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "An observer cannot change a committed revocation.")]
    private async Task RotateReplayAsync(AuthorizationServices<TClient, TUser> services, IRefreshTokenStore<TClient, TUser> store, TClient client, string value, CancellationToken cancellationToken)
    {
        var replayed = await store.GetRevokedRefreshTokenAsync(value, cancellationToken).ConfigureAwait(false);
        if (replayed?.FamilyId is not { Length: > 0 } family || replayed.Token.Client.Id != client.Id || !replayed.Credential.MatchesPresented(value) ||
            await InGraceAsync(store, replayed, family, cancellationToken).ConfigureAwait(false)) return;
        var revoked = await store.RevokeFamilyAsync(family, cancellationToken).ConfigureAwait(false);
        if (services.OnTokenReuseAsync != null)
        {
            try { await services.OnTokenReuseAsync(new(family, replayed.Token.Client, replayed.Token.User, revoked), cancellationToken).ConfigureAwait(false); }
            catch (Exception e) { cancellationToken.ThrowIfCancellationRequested(); options.Report(LogFailure, e); }
        }
    }

    private async Task<HttpResponseMessage> RotateAsync(AuthorizationServices<TClient, TUser> services, AuthenticatedClient<TClient> caller,
        IReadOnlyList<KeyValuePair<string, string>> form, Scope? requested, TokenConfirmation? binding, CancellationToken cancellationToken)
    {
        var client = caller.Client;
        var store = (IRefreshTokenStore<TClient, TUser>)services.Tokens;
        var value = Single(form, "refresh_token") ?? throw Invalid("refresh_token parameter required");
        if (value is "" or Secret.Placeholder) throw InvalidGrant("invalid refresh_token");
        RefreshToken<TClient, TUser>? current;
        try
        {
            current = await store.GetRefreshTokenAsync(value, cancellationToken).ConfigureAwait(false);
            if (current == null) await RotateReplayAsync(services, store, client, value, cancellationToken).ConfigureAwait(false);
        }
        catch (OAuth2Exception error) { throw LookupFailure(error); }
        if (current == null) throw InvalidGrant("invalid refresh_token");
        var token = current.Token;
        if (!current.Credential.MatchesPresented(value) || Expiry.IsExpired(options.Clock, current.RefreshTokenExpiresAt) || token.User == null || token.Actor != null) throw InvalidGrant("invalid refresh_token");
        if (token.Client.Id != client.Id) throw InvalidGrant("refresh_token was issued to another client");
        if (token.Confirmation != null && caller.Method == ClientAuthenticationMethod.None && token.Confirmation != binding) throw InvalidGrant("refresh_token is bound to another DPoP key");
        if (options.RefreshToken!.ResourceIndicators)
        {
            var items = form.Where(x => x.Key == "resource").ToArray();
            if (items.Length > 1 || items.Length == 1 && ResourceIndicator.Parse(items[0].Value) != token.Resource) throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });
        }
        else if (token.Resource != null) throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "resource-bound refresh is not supported" });
        var grant = current.RefreshScope ?? token.Scope;
        if (requested != null && grant?.Contains(requested) != true) throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "requested scope exceeds the scope of the original grant" });
        requested ??= grant;
        var access = await Grants.AcceptScopeAsync(services.Policy, client, token.User, requested, cancellationToken).ConfigureAwait(false);
        if (access != null && (requested?.Contains(access) != true ||
            (services.ScopesSupported ?? options.ScopesSupported) is { } supported && !supported.Contains(access))) throw new OAuth2Exception(ErrorCode.InvalidScope);
        var issued = await GenerateUserTokenAsync(services, new(client, token.User)
        {
            Scope = access,
            Resource = token.Resource,
            AuthenticationContext = token.AuthenticationContext,
            Extensions = new(null, binding)
        }, true, current, null, null, cancellationToken).ConfigureAwait(false);
        if (issued is not IssuedToken<TClient, TUser>.WithRefresh next || current.Credential.Matches(next.Refresh.Credential)) throw new OAuth2Exception(ErrorCode.ServerError);
        var before = Basis(next.Token);
        var id = await PrepareAsync(services, next.Token, null, true, cancellationToken).ConfigureAwait(false);
        if (before != Basis(next.Token)) throw new OAuth2Exception(ErrorCode.ServerError);
        cancellationToken.ThrowIfCancellationRequested();
        if (Expiry.IsExpired(options.Clock, current.RefreshTokenExpiresAt) || Expiry.IsExpired(options.Clock, next.Refresh.RefreshTokenExpiresAt)) throw InvalidGrant("invalid refresh_token");
        var rotated = await store.RotateAsync(current, next.Refresh, cancellationToken).ConfigureAwait(false) ?? throw InvalidGrant("refresh_token was already consumed");
        var saved = new IssuedToken<TClient, TUser>.WithRefresh(rotated);
        await ClientCredentialsGrant.VerifySavedAsync(store, issued, saved, options, cancellationToken, replayCanRevoke: true).ConfigureAwait(false);
        return TokenResponse(saved, id);
    }
}
