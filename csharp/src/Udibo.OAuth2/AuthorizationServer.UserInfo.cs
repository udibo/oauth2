using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private readonly ResourceServer<TClient, TUser> userInfo;
    private static readonly RequireConditions OpenId = new() { Scope = Scope.Parse("openid") };

    private async Task<ResourceServices<TClient, TUser>> ResolveUserInfoAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var resolved = await ResolveAsync(request, cancellationToken).ConfigureAwait(false);
        var endpoint = resolved.UserInfoEndpoint;
        if (endpoint == null && resolved.Issuer is { } issuer) endpoint = new Uri(issuer.OriginalString.TrimEnd('/') + "/userinfo");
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
        if (request.Method != HttpMethod.Get && request.Method != HttpMethod.Post)
        {
            var refused = new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
            refused.Content.Headers.Allow.Add("GET");
            refused.Content.Headers.Allow.Add("POST");
            return refused;
        }
        try
        {
            var context = await userInfo.AuthenticateAsync(request, OpenId, cancellationToken).ConfigureAwait(false);
            var user = context.User ?? throw new OAuth2Exception(ErrorCode.InvalidToken, new() { Message = "access token has no resource owner" });

            var claims = await ClaimsAsync(user, context.Token, cancellationToken).ConfigureAwait(false);
            if (Expiry.IsExpired(options.Clock, context.Token.AccessTokenExpiresAt, options.ClockSkew)) throw new OAuth2Exception(ErrorCode.InvalidToken, new() { Message = "access token has expired" });
            var bytes = Encoding.UTF8.GetBytes(claims.ToJsonString());
            JwsKey.ValidateJson(bytes);
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
            response.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json;charset=UTF-8");
            response.Headers.CacheControl = new() { NoStore = true };
            return response;
        }
        catch (Exception error)
        {
            var mapped = OAuth2Exception.FromException(error, cancellationToken);
            if (mapped.Status >= 500) options.Report(LogFailure, error);
            return userInfo.CreateErrorResponse(mapped, cancellationToken);
        }
    }
}
