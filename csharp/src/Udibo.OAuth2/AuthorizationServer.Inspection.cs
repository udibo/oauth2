using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Revocation outcome for a previously rotated credential, without its secret.</summary>
/// <example><code>
/// static bool Revoked(RotatedOutRevocationEvent&lt;IClient, IUser&gt; change) =&gt; change.FamilyRevoked;
/// </code></example>
public sealed class RotatedOutRevocationEvent<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    internal RotatedOutRevocationEvent(string familyId, TClient client, TUser? user, bool revoked)
    {
        FamilyId = familyId; Client = client; User = user; FamilyRevoked = revoked;
    }
    /// <summary>Family identifier from the rotated credential.</summary>
    public string FamilyId { get; }
    /// <summary>Owner registration.</summary>
    public TClient Client { get; }
    /// <summary>Resource owner, when present.</summary>
    public TUser? User { get; }
    /// <summary>Whether the operation revoked any live member.</summary>
    public bool FamilyRevoked { get; }
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    /// <summary>Handles RFC 7662 token introspection. By default any authenticated confidential client may inspect a token.</summary>
    public Task<HttpResponseMessage> HandleIntrospectionRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default) =>
        InspectAsync(request, false, cancellationToken);

    /// <summary>Handles RFC 7009 revocation for a credential belonging to the requesting client.</summary>
    public Task<HttpResponseMessage> HandleRevocationRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default) =>
        InspectAsync(request, true, cancellationToken);

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Endpoint boundary propagates cancellation and masks storage errors.")]
    private async Task<HttpResponseMessage> InspectAsync(HttpRequestMessage request, bool revoke, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var endpoint = (revoke ? ServerEndpoint.Revocation : ServerEndpoint.Introspection);
        if (!endpoint.Methods.Contains(request.Method.Method)) return endpoint.Refusal();
        try
        {
            var form = await ReadFormAsync(request, cancellationToken).ConfigureAwait(false);
            var value = Single(form, "token");
            var hint = Single(form, "token_type_hint");
            var services = await ResolveServicesAsync(request, cancellationToken).ConfigureAwait(false);
            var caller = await ClientCredentials.Extract(request, form).AuthenticateAsync(services.Clients, false, cancellationToken).ConfigureAwait(false);
            if (!revoke && caller.Method == ClientAuthenticationMethod.None)
                throw new OAuth2Exception(ErrorCode.InvalidClient, new() { Message = "a public client cannot introspect tokens" });
            if (value == null) throw Invalid("token parameter required");
            try
            {
                var result = await ResolveTokenAsync(services.Tokens, value, hint, cancellationToken).ConfigureAwait(false);
                if (revoke)
                {
                    await RevokeAsync(services, caller.Client, value, result, cancellationToken).ConfigureAwait(false);
                    return new HttpResponseMessage(HttpStatusCode.OK);
                }
                var body = await DescribeAsync(services, caller.Client, result, cancellationToken).ConfigureAwait(false);
                var bytes = Encoding.UTF8.GetBytes(body.ToJsonString());
                JwsKey.ValidateJson(bytes);
                var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
                response.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json;charset=UTF-8");
                return NoStore(response);
            }
            catch (OAuth2Exception error) when (error.Status < 500)
            {
                if (revoke) return new HttpResponseMessage(HttpStatusCode.OK);
                return NoStore(EndpointFailure.Respond(FixedAnswer.Introspection, error, request, cancellationToken: cancellationToken));
            }
            catch (OAuth2Exception error) { throw new OAuth2Exception(ErrorCode.ServerError, new() { Cause = error }); }
        }
        catch (Exception error) { return AuthenticationError(request, error, cancellationToken); }
    }

    private static async Task<IssuedToken<TClient, TUser>?> ResolveTokenAsync(ITokenStore<TClient, TUser> store, string value, string? hint, CancellationToken cancellationToken)
    {
        if (value.Length == 0 || value == Secret.Placeholder) return null;
        async Task<IssuedToken<TClient, TUser>?> RefreshAsync()
        {
            var pair = await store.GetRefreshTokenAsync(value, cancellationToken).ConfigureAwait(false);
            return pair != null && pair.Credential.MatchesPresented(value) ? new IssuedToken<TClient, TUser>.WithRefresh(pair) : null;
        }
        bool first = hint == "refresh_token";
        if (first && await RefreshAsync().ConfigureAwait(false) is { } refresh) return refresh;
        var access = await store.GetTokenAsync(value, cancellationToken).ConfigureAwait(false);
        if (access != null && access.AccessToken.MatchesPresented(value)) return new IssuedToken<TClient, TUser>.Access(access);
        return first ? null : await RefreshAsync().ConfigureAwait(false);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "A failed notification cannot reverse a committed revocation.")]
    private async Task RevokeAsync(AuthorizationServices<TClient, TUser> services, TClient caller, string value, IssuedToken<TClient, TUser>? result, CancellationToken cancellationToken)
    {
        var store = services.Tokens;
        if (value.Length == 0 || value == Secret.Placeholder) return;
        if (result != null)
        {
            if (result.Token.Client.Id != caller.Id) return;
            var hint = result is IssuedToken<TClient, TUser>.Access ? TokenTypeHint.AccessToken : TokenTypeHint.RefreshToken;
            if (await store.RevokeAsync(value, hint, cancellationToken).ConfigureAwait(false) || hint == TokenTypeHint.AccessToken) return;
        }
        var prior = await store.GetRevokedRefreshTokenAsync(value, cancellationToken).ConfigureAwait(false);
        if (prior is { RotatedAt: not null, FamilyId: { Length: > 0 } family } && prior.Token.Client.Id == caller.Id && prior.Credential.MatchesPresented(value))
        {
            var revoked = await store.RevokeFamilyAsync(family, cancellationToken).ConfigureAwait(false);
            if (services.OnRotatedOutRevocationAsync == null) return;
            try { await services.OnRotatedOutRevocationAsync(new(family, prior.Token.Client, prior.Token.User, revoked), cancellationToken).ConfigureAwait(false); }
            catch (Exception error)
            {
                cancellationToken.ThrowIfCancellationRequested();
                options.Report(LogFailure, error);
            }
        }
    }

    internal static JsonObject Actor(ActorClaim actor)
    {
        var value = new JsonObject { ["sub"] = actor.Sub, ["client_id"] = actor.ClientId };
        if (actor.Act != null) value["act"] = Actor(actor.Act);
        return value;
    }

    private async Task<JsonObject> DescribeAsync(AuthorizationServices<TClient, TUser> services, TClient caller, IssuedToken<TClient, TUser>? result, CancellationToken cancellationToken)
    {
        var inactive = new JsonObject { ["active"] = false };
        if (result == null) return inactive;
        if (result is IssuedToken<TClient, TUser>.WithRefresh rotation && rotation.Refresh.RefreshScope is { } permissions)
        {
            var source = rotation.Token;
            var view = new Token<TClient, TUser>(source.AccessToken, source.Client, source.User)
            {
                Scope = permissions,
                Resource = source.Resource,
                Claims = source.Claims,
                Code = source.Code,
                AccessTokenExpiresAt = source.AccessTokenExpiresAt,
                CodeVerifierHash = source.CodeVerifierHash,
                Nonce = source.Nonce,
                AuthenticationContext = source.AuthenticationContext,
                Actor = source.Actor,
                ExchangedFrom = source.ExchangedFrom,
                Confirmation = source.Confirmation
            };
            var prior = rotation.Refresh;
            result = new IssuedToken<TClient, TUser>.WithRefresh(new(view, prior.Credential)
            {
                RefreshScope = permissions,
                FamilyId = prior.FamilyId,
                FamilyCreatedAt = prior.FamilyCreatedAt,
                RefreshTokenExpiresAt = prior.RefreshTokenExpiresAt,
                RotatedAt = prior.RotatedAt
            });
        }
        var token = result.Token;
        var expires = result is IssuedToken<TClient, TUser>.WithRefresh pair ? pair.Refresh.RefreshTokenExpiresAt : token.AccessTokenExpiresAt;
        if (Expiry.IsExpired(options.Clock, expires)) return inactive;
        if (services.CanIntrospectAsync != null && !await services.CanIntrospectAsync(caller, result, cancellationToken).ConfigureAwait(false)) return inactive;
        if (Expiry.IsExpired(options.Clock, expires)) return inactive;
        var response = new JsonObject { ["active"] = true, ["client_id"] = token.Client.Id };
        if (result is IssuedToken<TClient, TUser>.Access) response["token_type"] = token.Confirmation == null ? "Bearer" : "DPoP";
        if (token.Resource != null) response["aud"] = token.Resource;
        if (token.Actor != null) response["act"] = Actor(token.Actor);
        if (token.Confirmation != null) response["cnf"] = new JsonObject { ["jkt"] = token.Confirmation.Jkt };
        if (token.Scope is { Tokens.Count: > 0 }) response["scope"] = token.Scope.ToString();
        if (expires != null) response["exp"] = expires.Value.ToUnixTimeSeconds();
        if (services.Issuer != null) response["iss"] = services.Issuer.OriginalString;
        if (token.User != null)
        {
            response["sub"] = Subjects.Resolve(token.Client, token.User);
            if (token.User.Username is { Length: > 0 } name) response["username"] = name;
        }
        if (services.IntrospectionClaimsAsync != null)
        {
            var claims = await services.IntrospectionClaimsAsync(result, cancellationToken).ConfigureAwait(false);
            foreach (var (key, value) in claims)
                if (key is not ("act" or "cnf") && (token.User != null || key is not ("sub" or "username")) && !response.ContainsKey(key))
                    response.Add(key, value?.DeepClone());
        }
        return Expiry.IsExpired(options.Clock, expires) ? inactive : response;
    }
}
