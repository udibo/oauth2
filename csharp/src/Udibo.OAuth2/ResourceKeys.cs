using System.Text.Json;

namespace Udibo.OAuth2;

internal sealed class ResourceKeys
{
    private readonly JwksTokenReaderOptions options;
    private readonly EndpointHttp transport;
    private readonly Lock gate = new();
    private Uri? address;
    private JsonElement keys;
    private DateTimeOffset fetched;
    private DateTimeOffset? attempted;
    private TaskCompletionSource<JsonElement>? loading;

    internal ResourceKeys(JwksTokenReaderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options.Issuer);
        if (!EndpointHttp.Safe(options.Issuer, false) || options.Issuer.Query.Length != 0) throw new ArgumentException("Unsafe issuer.", nameof(options));
        if (options.MinFetchInterval < TimeSpan.Zero || options.MaxStale < options.MinFetchInterval || options.CacheMaxAge < TimeSpan.Zero ||
            options.MaxResponseBytes < 1 || options.MaxResponseBytes >= Array.MaxLength) throw new ArgumentOutOfRangeException(nameof(options));
        this.options = options;
        address = options.Jwks;
        if (address != null && !Allowed(address)) throw new ArgumentException("Unsafe JWKS endpoint.", nameof(options));
        transport = new(options.TrustedHttpClient ?? EndpointHttp.PublicClient, options.Clock, options.Timeout);
    }

    private bool Allowed(Uri uri) => EndpointHttp.Safe(uri, false) && (uri.Scheme == "https" || options.Issuer.Scheme == "http");

    private Task<JsonElement> ReadAsync(Uri uri)
    {
        static HttpRequestMessage Create(Uri target)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, target);
            request.Headers.Accept.ParseAdd("application/json");
            return request;
        }
        return transport.JsonAsync(Create, uri, false, options.MaxResponseBytes, CancellationToken.None, EndpointHttp.CheckResourceStatus);
    }

    private async Task<Uri> DiscoverAsync()
    {
        string origin = options.Issuer.GetLeftPart(UriPartial.Authority);
        string path = options.Issuer.AbsolutePath;
        if (path.EndsWith('/')) path = path[..^1];
        string[] locations = ["/.well-known/oauth-authorization-server" + path, "/.well-known/openid-configuration" + path, path + "/.well-known/openid-configuration"];
        UpstreamOAuth2Exception? transient = null;
        foreach (var location in locations.Distinct(StringComparer.Ordinal))
        {
            try
            {
                var metadata = await ReadAsync(new Uri(origin + location)).ConfigureAwait(false);
                if (metadata.TryGetProperty("issuer", out var issuer) && issuer.ValueKind == JsonValueKind.String && issuer.GetString() == options.Issuer.OriginalString &&
                    metadata.TryGetProperty("jwks_uri", out var url) && url.ValueKind == JsonValueKind.String && Uri.TryCreate(url.GetString(), UriKind.Absolute, out var uri) && Allowed(uri))
                    return uri;
            }
            catch (UpstreamOAuth2Exception error)
            {
                if (error.Code == ErrorCode.TemporarilyUnavailable) transient = error;
            }
        }
        throw transient ?? EndpointHttp.Invalid("No trusted issuer key address.");
    }

    internal Task<JsonElement> GetAsync(bool force, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource<JsonElement> completion;
        JsonElement previous;
        lock (gate)
        {
            var now = options.Clock.GetUtcNow();
            var age = now - fetched;
            if (age < TimeSpan.Zero || age > options.MaxStale) keys = default;
            previous = keys;
            bool usable = keys.ValueKind == JsonValueKind.Array;
            if (usable && !force && age <= options.CacheMaxAge) return Task.FromResult(keys);
            if (loading != null) return usable && !force ? Task.FromResult(keys) : loading.Task.WaitAsync(cancellationToken);
            if (attempted is { } last && now >= last && now - last < options.MinFetchInterval)
            {
                if (usable) return Task.FromResult(keys);
                throw new UpstreamOAuth2Exception(ErrorCode.TemporarilyUnavailable, "Key retrieval is cooling down.", null, null);
            }
            loading = completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        _ = FetchAsync(completion);
        return previous.ValueKind == JsonValueKind.Array && !force ? Task.FromResult(previous) : completion.Task.WaitAsync(cancellationToken);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Complete every waiter with the loader error, including on background refresh.")]
    private async Task FetchAsync(TaskCompletionSource<JsonElement> completion)
    {
        try
        {
            address ??= await DiscoverAsync().ConfigureAwait(false);
            var document = await ReadAsync(address).ConfigureAwait(false);
            if (!document.TryGetProperty("keys", out var set) || set.ValueKind != JsonValueKind.Array) throw EndpointHttp.Invalid("Missing signing keys.");
            lock (gate)
            {
                fetched = options.Clock.GetUtcNow();
                attempted = fetched;
                keys = set;
                loading = null;
                completion.SetResult(keys);
            }
        }
        catch (Exception error)
        {
            lock (gate)
            {
                loading = null;
                try { attempted = options.Clock.GetUtcNow(); }
                catch (Exception clockError)
                {
                    completion.SetException(clockError);
                    _ = completion.Task.Exception;
                    return;
                }
                if (error is UpstreamOAuth2Exception && keys.ValueKind == JsonValueKind.Array && attempted >= fetched && attempted - fetched <= options.MaxStale)
                    completion.SetResult(keys);
                else
                {
                    completion.SetException(error);
                    _ = completion.Task.Exception;
                }
            }
        }
    }
}
