using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>OAuth server addresses for explicit configuration or validated discovery.</summary>
/// <example><code>
/// static Task&lt;AuthorizationServerEndpoints&gt; LoadAsync(IssuerDiscovery issuer) =&gt; issuer.GetEndpointsAsync();
/// </code></example>
public sealed class AuthorizationServerEndpoints
{
    /// <summary>Authorization endpoint used to begin a sign-in.</summary>
    public Uri? Authorization { get; init; }
    /// <summary>Token endpoint used to redeem grants.</summary>
    public Uri? Token { get; init; }
    /// <summary>RFC 7009 revocation endpoint.</summary>
    public Uri? Revocation { get; init; }
    /// <summary>RFC 7662 introspection endpoint.</summary>
    public Uri? Introspection { get; init; }
    /// <summary>RFC 8628 device authorization endpoint.</summary>
    public Uri? DeviceAuthorization { get; init; }
    /// <summary>OpenID Connect UserInfo endpoint.</summary>
    public Uri? UserInfo { get; init; }
    /// <summary>OpenID Connect logout endpoint.</summary>
    public Uri? EndSession { get; init; }
    /// <summary>Issuer's public signing key set.</summary>
    public Uri? Jwks { get; init; }

    internal void Validate(bool allowInsecure)
    {
        foreach (var endpoint in new[] { Authorization, Token, Revocation, Introspection, DeviceAuthorization, UserInfo, EndSession, Jwks })
            if (endpoint != null && !EndpointHttp.Safe(endpoint, allowInsecure)) throw new ArgumentException("Expected an absolute HTTPS endpoint or an allowed HTTP endpoint.");
    }

    internal static AuthorizationServerEndpoints Read(JsonElement document, bool allowInsecure)
    {
        Uri? Endpoint(string name)
        {
            if (!document.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return null;
            if (value.ValueKind != JsonValueKind.String) throw EndpointHttp.Invalid("Invalid endpoint type in discovery document.");
            var text = value.GetString();
            if (string.IsNullOrEmpty(text)) return null;
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || !EndpointHttp.Safe(uri, allowInsecure))
                throw EndpointHttp.Invalid("Unsafe endpoint in discovery document.");
            return uri;
        }
        return new()
        {
            Authorization = Endpoint("authorization_endpoint"),
            Token = Endpoint("token_endpoint"),
            Revocation = Endpoint("revocation_endpoint"),
            Introspection = Endpoint("introspection_endpoint"),
            DeviceAuthorization = Endpoint("device_authorization_endpoint"),
            UserInfo = Endpoint("userinfo_endpoint"),
            EndSession = Endpoint("end_session_endpoint"),
            Jwks = Endpoint("jwks_uri")
        };
    }
}

internal sealed class EndpointHttp
{
    internal static HttpClient PublicClient { get; } = new(PublicNetwork.CreateHandler()) { Timeout = Timeout.InfiniteTimeSpan };
    private readonly HttpClient http;
    private readonly TimeSpan timeout;
    private readonly TimeProvider clock;
    internal EndpointHttp(HttpClient http, TimeProvider clock, TimeSpan? timeout)
    {
        this.http = http ?? throw new ArgumentNullException(nameof(http));
        this.clock = clock;
        this.timeout = timeout ?? TimeSpan.FromSeconds(ProtocolDefaults.RequestTimeout);
        if (this.timeout <= TimeSpan.Zero || this.timeout.TotalMilliseconds > uint.MaxValue - 1) throw new ArgumentOutOfRangeException(nameof(timeout));
    }

    internal static bool Safe(Uri url, bool allowInsecure) => url.IsAbsoluteUri && url.Host.Length > 0 && url.UserInfo.Length == 0 &&
        url.Fragment.Length == 0 && !url.OriginalString.Any(c => c == '\\' || char.IsControl(c)) &&
        (url.Scheme == "https" || url.Scheme == "http" && (allowInsecure || url.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || url.Host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) || url.Host == "[::1]" || url.HostNameType == UriHostNameType.IPv4 && url.Host.StartsWith("127.", StringComparison.Ordinal)));

    internal static UpstreamOAuth2Exception Invalid(string message) => new(ErrorCode.ServerError, message, null, null);

    internal static void CheckResourceStatus(HttpResponseMessage response)
    {
        if (!response.IsSuccessStatusCode) throw new UpstreamOAuth2Exception((int)response.StatusCode >= 500 ? ErrorCode.TemporarilyUnavailable : ErrorCode.ServerError, "Issuer endpoint unavailable.", null, null);
    }

    private static bool SameOrigin(Uri origin, Uri next) => origin.Scheme == next.Scheme &&
        string.Equals(origin.IdnHost, next.IdnHost, StringComparison.OrdinalIgnoreCase) && origin.Port == next.Port;

    internal async Task<JsonElement> JsonAsync(Func<Uri, HttpRequestMessage> create, Uri uri, bool allowRedirects, int maxBytes, CancellationToken cancellationToken, Action<HttpResponseMessage>? observe = null, bool discardSuccess = false, bool permissionCheck = false)
    {
        using var deadline = new CancellationTokenSource(timeout, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        var token = linked.Token;
        var target = uri;
        try
        {
            for (int redirects = 0; ; redirects++)
            {
                token.ThrowIfCancellationRequested();
                using var request = create(target);
                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
                if (response.RequestMessage?.RequestUri is { } final && final != target)
                    throw Invalid("Disable automatic redirects on the OAuth HTTP handler.");
                if ((int)response.StatusCode is >= 300 and < 400)
                {
                    var location = response.Headers.Location;
                    if (!allowRedirects || redirects >= 10 || location == null || !Uri.TryCreate(target, location, out var next) ||
                        !Safe(next, true) || !SameOrigin(uri, next)) throw Invalid("Endpoint redirect refused.");
                    target = next;
                    continue;
                }
                if (permissionCheck && !response.IsSuccessStatusCode)
                {
                    string? code = null;
                    int? delay = null;
                    if (response.Headers.NonValidated.TryGetValues("Retry-After", out var values)
                        && values.Count == 1 && values.First() is { Length: >= 1 and <= 9 } value
                        && value.All(char.IsAsciiDigit))
                        delay = int.Parse(value, System.Globalization.CultureInfo.InvariantCulture);
                    try
                    {
                        var body = await ReadAsync(response, maxBytes, token, readRefusal: true).ConfigureAwait(false);
                        if (body.TryGetProperty("error", out var member) && member.ValueKind == JsonValueKind.String
                            && member.GetString() is { Length: >= 1 and <= 128 } text
                            && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
                            code = text;
                    }
                    catch (Exception ex) when (ex is UpstreamOAuth2Exception or IOException or HttpRequestException or OperationCanceledException or TimeoutException)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                    }
                    int status = (int)response.StatusCode;
                    throw new UpstreamOAuth2Exception(status >= 500 ? ErrorCode.TemporarilyUnavailable : ErrorCode.ServerError,
                        "Issuer endpoint unavailable.", null, null)
                    {
                        UpstreamStatus = status,
                        UpstreamCode = code,
                        RetryAfterSeconds = delay
                    };
                }
                observe?.Invoke(response);
                if (discardSuccess && response.IsSuccessStatusCode) return default;
                return await ReadAsync(response, maxBytes, token).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is HttpRequestException or IOException or OperationCanceledException or TimeoutException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw new UpstreamOAuth2Exception(ErrorCode.TemporarilyUnavailable, "The endpoint did not return a complete response.", null, e);
        }
    }

    internal static async Task<JsonElement> ReadAsync(HttpResponseMessage response, int maxBytes, CancellationToken cancellationToken, bool readRefusal = false)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(Math.Min(maxBytes + 1, 4096));
        try
        {
            var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            int length = 0;
            while (length <= maxBytes)
            {
                if (length == buffer.Length)
                {
                    var larger = ArrayPool<byte>.Shared.Rent((int)Math.Min(maxBytes + 1, (long)length * 2));
                    buffer.CopyTo(larger, 0);
                    CryptographicOperations.ZeroMemory(buffer);
                    ArrayPool<byte>.Shared.Return(buffer);
                    buffer = larger;
                }
                int count = await stream.ReadAsync(buffer.AsMemory(length, Math.Min(buffer.Length, maxBytes + 1) - length), cancellationToken).ConfigureAwait(false);
                if (count == 0) break;
                length += count;
            }
            cancellationToken.ThrowIfCancellationRequested();
            if (length > maxBytes) throw Invalid("Endpoint response exceeded its size limit.");
            try { JwsKey.ValidateJson(buffer.AsSpan(0, length)); }
            catch (InvalidOperationException) { throw Invalid("Invalid endpoint JSON text."); }
            var body = JsonElement.Parse(buffer.AsSpan(0, length), new JsonDocumentOptions { AllowDuplicateProperties = false });
            if (body.ValueKind != JsonValueKind.Object) throw Invalid("Expected an endpoint JSON object.");
            if (!readRefusal && !response.IsSuccessStatusCode) throw ReportedError(body) ?? Invalid("Endpoint request failed.");
            return body;
        }
        catch (JsonException) { throw Invalid("Invalid endpoint JSON."); }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
    internal static UpstreamOAuth2Exception? ReportedError(JsonElement body)
    {
        string? Read(string field) => body.TryGetProperty(field, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        var text = Read("error");
        if (string.IsNullOrEmpty(text)) return body.TryGetProperty("error", out _) ? Invalid("Invalid upstream error code.") : null;
        try
        {
            var code = ErrorCode.Parse(text);
            return new(code, Sanitize(Read("error_description") ?? text)!, Sanitize(Read("error_uri")), null);
        }
        catch (FormatException) { return Invalid("Invalid upstream error code."); }
    }

    private static string? Sanitize(string? value)
    {
        if (value == null) return null;
        var result = new System.Text.StringBuilder();
        bool control = false;
        foreach (char c in value)
        {
            if (!char.IsControl(c)) result.Append(c);
            else if (!control) result.Append(' ');
            control = char.IsControl(c);
        }
        string trimmed = result.ToString().Trim();
        if (trimmed.Length <= 200) return trimmed;
        return char.IsHighSurrogate(trimmed[199]) ? trimmed[..199] + '\uFFFD' : trimmed[..200];
    }
}

/// <summary>Validates issuer metadata and resolves endpoints from RFC 8414 or OpenID Connect discovery.</summary>
/// <example><code>
/// static Task&lt;AuthorizationServerEndpoints&gt; LoadAsync(IssuerDiscovery issuer) =&gt; issuer.GetEndpointsAsync();
/// </code></example>
public sealed class IssuerDiscovery
{
    private readonly IDiscoveryCache cache;
    private readonly EndpointHttp transport;
    private readonly bool insecure;
    private readonly string issuer;
    private readonly Uri issuerBase;
    /// <summary>Creates discovery for one issuer. The default transport permits public IPs only. An injected trusted client must disable automatic redirects and cookies.
    /// Use PublicNetwork.CreateHandler for untrusted hosts. Share a cache only within one network trust policy.</summary>
    public IssuerDiscovery(Uri issuer, HttpClient? trustedHttpClient = null, IDiscoveryCache? cache = null, TimeProvider? clock = null, TimeSpan? timeout = null, bool allowInsecureEndpoints = false)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        if (!EndpointHttp.Safe(issuer, allowInsecureEndpoints) || issuer.Query.Length != 0) throw new ArgumentException("Unsafe issuer.", nameof(issuer));
        this.issuer = issuer.OriginalString;
        issuerBase = new Uri(Trim(this.issuer) + "/");
        insecure = allowInsecureEndpoints;
        clock ??= TimeProvider.System;
        transport = new(trustedHttpClient ?? EndpointHttp.PublicClient, clock, timeout);
        this.cache = cache ?? new MemoryDiscoveryCache(clock);
    }

    private static string Trim(string text) => text.EndsWith('/') ? text[..^1] : text;
    private void CheckIssuer(JsonElement metadata)
    {
        if (!metadata.TryGetProperty("issuer", out var value) || value.ValueKind != JsonValueKind.String || Trim(value.GetString()!) != Trim(issuer))
            throw EndpointHttp.Invalid("The discovery document did not identify the configured issuer.");
    }

    private async Task<JsonElement> FetchAsync(CancellationToken cancellationToken)
    {
        static HttpRequestMessage Request(Uri url)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Accept.ParseAdd("application/json");
            return request;
        }
        async Task<JsonElement> LoadAsync(string path)
        {
            var document = await transport.JsonAsync(Request, new Uri(issuerBase, path), true, ProtocolDefaults.MaxKeySetBytes, cancellationToken).ConfigureAwait(false);
            CheckIssuer(document);
            return document;
        }
        JsonElement metadata;
        try { metadata = await LoadAsync(".well-known/oauth-authorization-server").ConfigureAwait(false); }
        catch (UpstreamOAuth2Exception) { metadata = await LoadAsync(".well-known/openid-configuration").ConfigureAwait(false); }
        _ = AuthorizationServerEndpoints.Read(metadata, insecure);
        return metadata;
    }

    /// <summary>Returns a verified issuer document, coalescing concurrent loads by default.</summary>
    public async Task<DiscoveryCacheEntry> DiscoverAsync(CancellationToken cancellationToken = default)
    {
        var entry = await cache.ResolveAsync(issuer, FetchAsync, cancellationToken).ConfigureAwait(false);
        CheckIssuer(entry.Metadata);
        _ = AuthorizationServerEndpoints.Read(entry.Metadata, insecure);
        return entry;
    }

    /// <summary>Resolves the endpoint addresses and checks them against this client's transport policy.</summary>
    public async Task<AuthorizationServerEndpoints> GetEndpointsAsync(CancellationToken cancellationToken = default)
    {
        var entry = await DiscoverAsync(cancellationToken).ConfigureAwait(false);
        return AuthorizationServerEndpoints.Read(entry.Metadata, insecure);
    }
}
