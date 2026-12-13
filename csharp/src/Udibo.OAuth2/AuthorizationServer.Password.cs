namespace Udibo.OAuth2;

/// <summary>Legacy password grant for existing integrations only. Use the authorization code flow for new clients.
/// The user service must reject accounts requiring another factor.</summary>
/// <example><code>
/// static bool Enabled(AuthorizationServerOptions&lt;IClient, IUser&gt; options) =&gt; options.Password is not null;
/// </code></example>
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
        var scope = await Grants.AcceptScopeAsync(services.Policy, client, user, requested, cancellationToken).ConfigureAwait(false);
        var issued = await GenerateUserTokenAsync(services, new(client, user) { Scope = scope, Extensions = new(Confirmation: binding) },
            options.Password!.AllowRefreshToken, null, null, null, cancellationToken).ConfigureAwait(false);
        var before = Basis(issued.Token);
        var id = await PrepareAsync(services, issued.Token, null, false, cancellationToken).ConfigureAwait(false);
        if (before != Basis(issued.Token)) throw new OAuth2Exception(ErrorCode.ServerError);
        cancellationToken.ThrowIfCancellationRequested();
        var saved = await Grants.SaveIssuedTokenAsync(services.Tokens, issued, cancellationToken).ConfigureAwait(false);
        await ClientCredentialsGrant.VerifySavedAsync(services.Tokens, issued, saved, options, cancellationToken).ConfigureAwait(false);
        return TokenResponse(saved, id);
    }
}
