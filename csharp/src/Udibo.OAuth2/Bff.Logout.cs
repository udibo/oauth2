using System.Net;

namespace Udibo.OAuth2;

/// <summary>Receive signed logout tokens from the configured provider.</summary>
/// <example><code>
/// static int BodyLimit(BffBackchannelOptions options) =&gt; options.MaxBodyBytes;
/// </code></example>
public sealed record BffBackchannelOptions
{
    /// <summary>Atomic spends shared by all replicas. Logout identifiers use a dedicated prefix.</summary>
    public required IDpopReplayStore ReplayStore { get; init; }
    /// <summary>Optional application verifier. Validate issuer, audience, signature, expiry and logout claims. Return null on refusal.
    /// The default uses the configured issuer and rejects expired tokens without grace.</summary>
    public Func<Secret, CancellationToken, Task<LogoutTokenSubject?>>? VerifyAsync { get; init; }
    /// <summary>Maximum encoded form size before any issuer request.</summary>
    public int MaxBodyBytes { get; init; } = ProtocolDefaults.MaxRequestBodyBytes;
}

public sealed partial class Bff
{
    private bool LocalNavigation(HttpRequestMessage request)
    {
        if (request.Headers.TryGetValues("Sec-Fetch-Site", out var sites))
            return sites.ToArray() is ["same-origin" or "none"];
        string origin = options.Origin.GetLeftPart(UriPartial.Authority);
        if (request.Headers.TryGetValues("Origin", out var origins))
            return origins.ToArray() is [var value] && value == origin;
        return request.Headers.TryGetValues("Referer", out var refs) && refs.ToArray() is [var text] &&
            Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.UserInfo.Length == 0 && uri.GetLeftPart(UriPartial.Authority) == origin;
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Remote revocation is best effort after local logout.")]
    private async Task<HttpResponseMessage> LogoutAsync(HttpRequestMessage request, Uri url, CancellationToken ct)
    {
        var cookie = Cookie(request);
        if (cookie is not null && options.CsrfEnabled && (request.Method == HttpMethod.Get ? !LocalNavigation(request) : MissingCsrf(request, cookie)))
            return request.Method == HttpMethod.Get ? Error("csrf_validation_failed", HttpStatusCode.Forbidden) : CsrfHeaderError();
        var destination = new Uri(options.Origin, Destination(Query(url, "return_to")));
        var data = await ReadAsync(cookie, ct).ConfigureAwait(false);
        if (cookie is not null && (Shared || data != null))
        {
            await DestroyAsync(cookie, ct).ConfigureAwait(false);
            if (data?.RefreshToken is { } secret)
            {
                try { await keyOwner.RevokeAsync(secret, TokenTypeHint.RefreshToken, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception) { /* Local logout is final. */ }
            }
        }
        if (options.RpInitiatedLogout &&
            await keyOwner.EndSessionAsync(data?.Tokens.IdToken, destination, true, ct).ConfigureAwait(false) is { } redirect)
            destination = new(redirect.Expose());
        var result = Redirect(new(), destination);
        if (request.Method == HttpMethod.Post) result.StatusCode = HttpStatusCode.SeeOther;
        BffCookies.Write(result, cookieName, options.Cookie, null, null);
        BffCookies.Write(result, loginName, LoginCookie, null, null);
        return result;
    }

    private async Task<HttpResponseMessage> BackchannelAsync(HttpRequestMessage request, BffBackchannelOptions receiver, CancellationToken ct)
    {
        var content = request.Content;
        if (content == null || !string.Equals(content.Headers.ContentType?.MediaType, "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) ||
            content.Headers.ContentLength > receiver.MaxBodyBytes) return Error();
        LogoutTokenSubject? verified;
        try
        {
            await content.LoadIntoBufferAsync(receiver.MaxBodyBytes, ct).ConfigureAwait(false);
            var bytes = await content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            if (bytes.Length > receiver.MaxBodyBytes) return Error();
            var fields = ProtocolText.DecodeForm(bytes).Where(pair => pair.Key == "logout_token").Take(2).ToArray();
            if (fields.Length != 1 || fields[0].Value is "" or Secret.Placeholder) return Error();
            var token = new Secret(fields[0].Value);
            verified = receiver.VerifyAsync == null
                ? await keyOwner.VerifyLogoutTokenAsync(token, ct).ConfigureAwait(false)
                : await receiver.VerifyAsync(token, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is FormatException or HttpRequestException or UpstreamOAuth2Exception) { return Error(); }
        if (verified == null || verified.ExpiresAt <= options.Clock.GetUtcNow().AddSeconds(receiver.VerifyAsync == null ? ProtocolDefaults.IdTokenClockTolerance : 0)) return Error();
        var key = "logout:" + Hash(options.Issuer.OriginalString) + ":" + Hash(verified.TokenId);
        if (!await receiver.ReplayStore.SpendAsync(key, verified.ExpiresAt, ct).ConfigureAwait(false)) return Error();
        var criteria = new LogoutCriteria(verified.Subject, verified.SessionId?.Expose());
        await ((IBackchannelLogoutStore)options.Sessions).DestroyByLogoutAsync(criteria, CancellationToken.None).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        return Json(new());
    }
}
