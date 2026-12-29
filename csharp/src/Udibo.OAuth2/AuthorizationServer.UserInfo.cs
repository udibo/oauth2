using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private readonly ResourceServer<TClient, TUser> userInfo;
    private static readonly RequireConditions OpenId = new() { Scope = Scope.Parse("openid") };

    private async Task<ResourceServices<TClient, TUser>> ResolveUserInfoAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var resolved = await ResolveServicesAsync(request, cancellationToken).ConfigureAwait(false);
        var endpoint = resolved.ProofUserInfoEndpoint;
        return new(resolved.Tokens, endpoint == null ? null : new Uri(endpoint.GetLeftPart(UriPartial.Authority))) { ProofTarget = endpoint };
    }

    private async Task<JsonObject> ClaimsAsync(TUser user, Token<TClient, TUser> token, CancellationToken cancellationToken)
    {
        var subject = Subjects.Resolve(token.Client, user);
        var claims = new JsonObject();
        if (options.UserClaimsAsync != null)
        {
            var extra = await options.UserClaimsAsync(user, token.Scope, token.AuthenticationContext, cancellationToken).ConfigureAwait(false);
            foreach (var member in extra) claims.Add(member.Key, member.Value?.DeepClone());
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (subject != user.Id) throw new OAuth2Exception(ErrorCode.ServerError);
        claims["sub"] = subject;
        if (token.Actor != null) claims["act"] = Actor(token.Actor);
        else claims.Remove("act");
        return claims;
    }

    /// <summary>Handles OpenID Connect UserInfo GET and POST. Requires an authenticated user token with openid scope.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "The resource boundary maps errors and propagates cancellation.")]
    public async Task<HttpResponseMessage> HandleUserInfoRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var endpoint = ServerEndpoint.UserInfo;
        if (!endpoint.Methods.Contains(request.Method.Method)) return endpoint.Refusal();
        try
        {
            var context = await userInfo.AuthenticateAsync(request, OpenId, cancellationToken).ConfigureAwait(false);
            var user = context.User ?? throw new OAuth2Exception(ErrorCode.InvalidToken, new() { Message = "access token has no resource owner" });

            var claims = await ClaimsAsync(user, context.Token, cancellationToken).ConfigureAwait(false);
            if (Expiry.IsExpired(options.Clock, context.Token.AccessTokenExpiresAt, options.ClockSkew)) throw new OAuth2Exception(ErrorCode.InvalidToken, new() { Message = "access token has expired" });
            return Document(claims, "no-store");
        }
        catch (Exception error)
        {
            var mapped = OAuth2Exception.FromException(error, cancellationToken);
            if (mapped.Status >= 500) options.Report(LogFailure, error);
            return userInfo.CreateErrorResponse(mapped, cancellationToken);
        }
    }
}
