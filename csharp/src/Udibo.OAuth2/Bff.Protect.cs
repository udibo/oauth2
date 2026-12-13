using System.Net;
using System.Net.Http.Headers;

namespace Udibo.OAuth2;

public sealed partial class Bff
{
    /// <summary>Authenticate an in-process API request and invoke the handler only after authorization.
    /// An explicit Authorization header takes precedence and is never combined with a cookie credential.
    /// Cookie requests require the configured CSRF header, including GET. The caller owns the response.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Translate errors once at the resource HTTP boundary, preserving rotated session cookies.")]
    public async Task<HttpResponseMessage> ProtectAsync<TClient, TUser>(HttpRequestMessage request,
        ResourceServer<TClient, TUser> resourceServer,
        Func<AuthenticatedContext<TClient, TUser>, CancellationToken, Task<HttpResponseMessage>> handler,
        RequireConditions? conditions = null, CancellationToken cancellationToken = default)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(resourceServer);
        ArgumentNullException.ThrowIfNull(handler);
        cancellationToken.ThrowIfCancellationRequested();
        if (options.Sessions is not (IRefreshLockStore or EncryptedCookieSessionStore))
            throw new InvalidOperationException("Local protection requires refresh locking or encrypted cookie storage.");
        if (request.RequestUri is not { IsAbsoluteUri: true } url || url.UserInfo.Length != 0 ||
            url.GetLeftPart(UriPartial.Authority) != options.Origin.GetLeftPart(UriPartial.Authority) ||
            request.Headers.Host is { } host && !host.Equals(url.Authority, StringComparison.OrdinalIgnoreCase) ||
            BffProxyUrl.Resolve(options.Origin, url.OriginalString, null) == null) return Error();

        Secret? cookie = null;
        Entry? entry = null;
        HttpResponseMessage response;
        try
        {
            using var authentication = new HttpRequestMessage(request.Method, url);
            foreach (var header in request.Headers.NonValidated)
                if (!header.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
                    authentication.Headers.TryAddWithoutValidation(header.Key, header.Value);
            if (!request.Headers.Contains("Authorization"))
            {
                cookie = Cookie(request);
                if (MissingCsrf(request, cookie)) return Error("csrf_validation_failed", HttpStatusCode.Forbidden);
                if (cookie is not null && await ReadAsync(cookie, cancellationToken).ConfigureAwait(false) is { } data)
                {
                    entry = new(cookie, data);
                    if (data.RefreshToken is not null && data.Tokens.AccessTokenExpiresAt is { } expiry &&
                        expiry - options.Clock.GetUtcNow() < (options.Proxy?.RefreshSkew ?? options.RefreshSkew))
                        entry = await RotateAsync(entry, cancellationToken).ConfigureAwait(false);
                    if (entry != null) authentication.Headers.Authorization = new AuthenticationHeaderValue("Bearer", entry.Data.Tokens.AccessToken.Expose());
                }
            }
            var context = await resourceServer.AuthenticateAsync(authentication, conditions, cancellationToken).ConfigureAwait(false);
            response = await handler(context, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) { response = resourceServer.CreateErrorResponse(error, cancellationToken); }

        try
        {
            response.Headers.CacheControl = new() { Private = true, NoStore = true };
            if (cookie is not null)
            {
                if (entry != null) WriteRotation(request, response, entry, cookie);
                else if (!Shared && response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                    BffCookies.Write(response, cookieName, options.Cookie, null, null);
            }
            return response;
        }
        catch { response.Dispose(); throw; }
    }
}
