namespace Udibo.OAuth2;

/// <summary>Legacy password grant for existing integrations only. Use the authorization code flow for new clients.
/// The user service must reject accounts requiring another factor.</summary>
public sealed class PasswordGrant
{
    /// <summary>Allow a refresh credential with the access token.</summary>
    public bool AllowRefreshToken { get; init; } = true;
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private async Task<HttpResponseMessage> PasswordAsync(AuthorizationServices<TClient, TUser> services, TClient client,
        IReadOnlyList<KeyValuePair<string, string>> form, Scope? requested, TokenConfirmation? binding, CancellationToken cancellationToken)
    {
        var username = Single(form, "username");
        if (string.IsNullOrEmpty(username)) throw Invalid("username parameter required");
        var password = Single(form, "password");
        if (string.IsNullOrEmpty(password)) throw Invalid("password parameter required");
        if (password == Secret.Placeholder) throw InvalidGrant("user authentication failed");
        var user = await services.Users!.GetAuthenticatedAsync(username, password, cancellationToken).ConfigureAwait(false) ?? throw InvalidGrant("user authentication failed");
        var scope = await services.Policy.AcceptedScopeAsync(client, user, requested, cancellationToken).ConfigureAwait(false) switch
        {
            ScopeDecision.Accept => requested,
            ScopeDecision.Grant accepted => accepted.Scope,
            _ => throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = requested == null ? "scope required" : "invalid scope" })
        };
        var issued = await GenerateUserTokenAsync(services, new(client, user) { Scope = scope, Extensions = new(Confirmation: binding) },
            options.Password!.AllowRefreshToken, null, null, null, cancellationToken).ConfigureAwait(false);
        var before = Basis(issued.Token);
        var id = await PrepareAsync(services, issued.Token, null, false, cancellationToken).ConfigureAwait(false);
        if (before != Basis(issued.Token)) throw new OAuth2Exception(ErrorCode.ServerError);
        cancellationToken.ThrowIfCancellationRequested();
        IssuedToken<TClient, TUser> saved = issued is IssuedToken<TClient, TUser>.WithRefresh pair ?
            new IssuedToken<TClient, TUser>.WithRefresh(await services.Tokens.SaveRefreshTokenAsync(pair.Refresh, cancellationToken).ConfigureAwait(false)) :
            new IssuedToken<TClient, TUser>.Access(await services.Tokens.SaveAsync(issued.Token, cancellationToken).ConfigureAwait(false));
        await ClientCredentialsGrant.VerifySavedAsync(services.Tokens, issued, saved, options, cancellationToken).ConfigureAwait(false);
        return TokenResponse(saved, id);
    }
}
