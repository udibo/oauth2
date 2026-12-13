using System.Net;
using System.Net.Http.Headers;

namespace Udibo.OAuth2;

/// <summary>Mount a single trusted resource API beneath the browser application.</summary>
/// <example><code>
/// static Uri Destination(BffProxyOptions proxy) =&gt; proxy.Upstream;
/// </code></example>
public sealed record BffProxyOptions
{
    /// <summary>Resource server root including any fixed path and query fields.</summary>
    public required Uri Upstream { get; init; }
    /// <summary>Local path removed before forwarding.</summary>
    public string Prefix { get; init; } = "/api";
    /// <summary>Refresh this far ahead of the access token deadline.</summary>
    public TimeSpan RefreshSkew { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>One retry after a Bearer invalid_token challenge on a bodyless request.</summary>
    public bool RetryOnUnauthorized { get; init; } = true;
    /// <summary>Window for overlapping requests to follow a replaced session cookie. Zero disables reuse.</summary>
    public TimeSpan RotatedCookieGrace { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Maximum number of replaced cookies retained locally.</summary>
    public int MaxRotatedCookies { get; init; } = 1000;
    /// <summary>Deadline to send the request and receive response headers.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Headers eligible for forwarding. Credential, forwarding, CSRF and connection headers are always removed.</summary>
    public IReadOnlyCollection<string> ForwardHeaders { get; init; } = DefaultForwardHeaders;
    /// <summary>Content negotiation, conditional requests, ranges and tracing.</summary>
    public static IReadOnlyList<string> DefaultForwardHeaders { get; } = Array.AsReadOnly<string>(
        ["accept","accept-language","content-language","content-type","if-match","if-modified-since","if-none-match","if-unmodified-since",
         "range","user-agent","baggage","traceparent","tracestate","x-request-id"]);
    /// <summary>Dedicated transport with redirects and cookies disabled. Defaults to the public network guard.</summary>
    public HttpClient? TrustedHttpClient { get; init; }
}

public sealed partial class Bff
{
    private static readonly string[] ConnectionHeaders =
        ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection"];
    private readonly HashSet<string> forward = new(StringComparer.OrdinalIgnoreCase);
    private void ConfigureProxy(BffProxyOptions proxy)
    {
        if (proxy.Upstream == null || !EndpointHttp.Safe(proxy.Upstream, options.AllowInsecureEndpoints) ||
            proxy.ForwardHeaders == null || proxy.ForwardHeaders.Any(string.IsNullOrWhiteSpace) ||
            proxy.MaxRotatedCookies <= 0 || proxy.RotatedCookieGrace < TimeSpan.Zero ||
            options.Sessions is not (IRefreshLockStore or EncryptedCookieSessionStore) ||
            proxy.Prefix == null || proxy.Prefix.Contains("//", StringComparison.Ordinal) ||
            !Safe(proxy.Prefix) || proxy.Prefix.EndsWith('/') || proxy.Prefix.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '/')) ||
            proxy.RefreshSkew < TimeSpan.Zero || proxy.Timeout <= TimeSpan.Zero || proxy.Timeout.TotalMilliseconds > uint.MaxValue - 1)
            throw new ArgumentException("Invalid proxy endpoint, mount or deadline.", nameof(proxy));
        forward.UnionWith(proxy.ForwardHeaders);
        forward.ExceptWith(ConnectionHeaders);
        forward.ExceptWith(["authorization", "cookie", "cookie2", "accept-encoding", "content-length", "host", "forwarded", "x-real-ip", options.CsrfHeader]);
        forward.RemoveWhere(h => h.StartsWith("x-forwarded-", StringComparison.OrdinalIgnoreCase));
    }
    private sealed class ForwardContent(HttpContent content) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => content.CopyToAsync(stream, context);
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) =>
            content.CopyToAsync(stream, context, cancellationToken);
        protected override bool TryComputeLength(out long length) { length = content.Headers.ContentLength ?? -1; return length >= 0; }
    }

    private async Task<HttpResponseMessage> ForwardAsync(HttpRequestMessage request, BffProxyOptions proxy, Uri address, Entry entry, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(request.Method, address);
        if (request.Content != null) message.Content = new ForwardContent(request.Content);
        var excluded = request.Headers.Connection.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var header in request.Headers.Concat(request.Content?.Headers.AsEnumerable() ?? []))
            if (forward.Contains(header.Key) && !excluded.Contains(header.Key) && !message.Headers.TryAddWithoutValidation(header.Key, header.Value))
                message.Content?.Headers.TryAddWithoutValidation(header.Key, header.Value);
        if (entry.Data.Tokens.TokenType != TokenScheme.Bearer) throw new InvalidOperationException("Expected a bearer session.");
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", entry.Data.Tokens.AccessToken.Expose());
        using var timeout = new CancellationTokenSource(proxy.Timeout, options.Clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
        var http = proxy.TrustedHttpClient ?? EndpointHttp.PublicClient;
        return await http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, linked.Token).ConfigureAwait(false);
    }

    private static void Filter(HttpResponseMessage response, Uri address, BffProxyOptions proxy)
    {
        response.RequestMessage = null;
        var excluded = response.Headers.Connection.ToHashSet(StringComparer.OrdinalIgnoreCase);
        excluded.UnionWith(ConnectionHeaders);
        excluded.UnionWith(["Set-Cookie", "Set-Cookie2", "Refresh", "X-Content-Type-Options"]);
        excluded.UnionWith(response.Headers.Concat(response.Content.Headers).Select(h => h.Key)
            .Where(n => n.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase)));
        foreach (var header in response.Headers.Select(h => h.Key).Where(excluded.Contains).ToArray()) response.Headers.Remove(header);
        foreach (var header in response.Content.Headers.Select(h => h.Key).Where(excluded.Contains).ToArray()) response.Content.Headers.Remove(header);
        string root = proxy.Upstream.AbsolutePath.TrimEnd('/');
        foreach (var (headers, name) in new (HttpHeaders, string)[] { (response.Headers, "Location"), (response.Content.Headers, "Content-Location") })
        {
            if (!headers.TryGetValues(name, out var values)) continue;
            var urls = values.ToArray();
            headers.Remove(name);
            if (urls is not [var value] || !Uri.TryCreate(address, value, out var url) || url.UserInfo.Length != 0 ||
                url.GetLeftPart(UriPartial.Authority) != proxy.Upstream.GetLeftPart(UriPartial.Authority) ||
                url.AbsolutePath != root && !url.AbsolutePath.StartsWith(root + "/", StringComparison.Ordinal)) continue;
            string suffix = url.AbsolutePath[root.Length..];
            headers.TryAddWithoutValidation(name, proxy.Prefix + (suffix.Length == 0 ? "/" : suffix) + url.Query + url.Fragment);
        }
        response.Headers.TryAddWithoutValidation("X-Content-Type-Options", "nosniff");
        var vary = response.Headers.Vary;
        if (!vary.Contains("*") && !vary.Contains("Cookie", StringComparer.OrdinalIgnoreCase)) vary.Add("Cookie");
        var policy = response.Headers.CacheControl ?? new();
        policy.PrivateHeaders.Clear();
        policy.Public = false;
        policy.SharedMaxAge = null;
        if (!policy.NoStore) policy.Private = true;
        response.Headers.CacheControl = policy;
    }

    private HttpResponseMessage SignedOut()
    {
        var response = Error("invalid_token", HttpStatusCode.Unauthorized);
        if (!Shared) BffCookies.Write(response, cookieName, options.Cookie, null, null);
        return response;
    }

    private void WriteRotation(HttpRequestMessage request, HttpResponseMessage response, Entry entry, Secret previous)
    {
        if (entry.Cookie.Matches(previous)) return;
        BffCookies.Write(response, cookieName, options.Cookie, entry.Cookie, Shared ? options.SharedCookieMaxAge : options.SessionMaxAge - (options.Clock.GetUtcNow() - entry.Data.CreatedAt));
        if (Shared || options.Cookie.SameSite != BffSameSite.Strict) return;
        var parts = (BffCookies.Read(request, loginName) ?? "").Split('.');
        var hashes = parts.Where(x => x.Length == 43).TakeLast(3).ToList();
        if (Recorded(parts, hashes) is { } prior && previous.Matches(prior)) WritePending(response, hashes, entry.Cookie);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Preserve committed cookie rotation on downstream failure and translate once at this HTTP boundary.")]
    private async Task<HttpResponseMessage> ProxyAsync(HttpRequestMessage request, Uri url, BffProxyOptions proxy, CancellationToken ct)
    {
        var cookie = Cookie(request);
        if (MissingCsrf(request, cookie)) return Error("csrf_validation_failed", HttpStatusCode.Forbidden);
        if (cookie is null || await ReadAsync(cookie, ct).ConfigureAwait(false) is not { } data) return SignedOut();
        var target = BffProxyUrl.Resolve(proxy.Upstream, url.OriginalString, proxy.Prefix);
        if (target == null || request.Method == HttpMethod.Trace || request.Method == HttpMethod.Connect) return Error();
        var address = new Uri(target);
        Entry? entry = new(cookie, data);
        var rotated = data.RefreshToken is not null && data.Tokens.AccessTokenExpiresAt is { } end && end - options.Clock.GetUtcNow() < proxy.RefreshSkew;
        HttpResponseMessage? response = null;
        try
        {
            if (rotated) entry = await RotateAsync(entry, ct).ConfigureAwait(false);
            if (entry == null) return SignedOut();
            response = await ForwardAsync(request, proxy, address, entry, ct).ConfigureAwait(false);
            if (proxy.RetryOnUnauthorized && (request.Content == null || request.Content.Headers.ContentLength == 0) && entry.Data.RefreshToken is not null &&
                response.StatusCode == HttpStatusCode.Unauthorized && response.Headers.TryGetValues("WWW-Authenticate", out var challenges) &&
                challenges.Any(c => DirectClient.Challenge(c, "Bearer", "invalid_token")))
            {
                response.Dispose();
                response = null;
                entry = await RotateAsync(entry, ct).ConfigureAwait(false);
                if (entry == null) return SignedOut();
                response = await ForwardAsync(request, proxy, address, entry, ct).ConfigureAwait(false);
            }
            Filter(response, address, proxy);
            WriteRotation(request, response, entry, cookie);
            var answer = response;
            response = null;
            return answer;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            var failure = OAuth2Exception.FromException(error, ct).ToResponse();
            if (entry != null) WriteRotation(request, failure, entry, cookie);
            return failure;
        }
        finally { response?.Dispose(); }
    }
}
