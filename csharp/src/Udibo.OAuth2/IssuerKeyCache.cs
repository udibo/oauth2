using System.Text.Json;

namespace Udibo.OAuth2;

// One instance per validated JWKS URI and transport policy.
internal sealed class IssuerKeyCache(EndpointHttp http, Uri endpoint, TimeProvider clock, int ttlMs = 3600000, int refetchIntervalMs = 30000)
{
    private readonly Lock gate = new();
    private JsonElement cached;
    private DateTimeOffset fetched;
    private DateTimeOffset? attempted;
    private TaskCompletionSource<JsonElement>? pending;

    internal Task<JsonElement> GetAsync(JsonElement header, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var now = clock.GetUtcNow();
        TaskCompletionSource<JsonElement> completion;
        lock (gate)
        {
            bool recent = attempted is { } last && now - last < TimeSpan.FromMilliseconds(refetchIntervalMs);
            if (cached.ValueKind == JsonValueKind.Array && now - fetched < TimeSpan.FromMilliseconds(ttlMs))
            {
                if (!header.TryGetProperty("kid", out _) || cached.EnumerateArray().Any(key => IdTokenValidation.Candidate(key, header)) || pending == null && recent)
                    return Task.FromResult(cached);
            }
            if (pending != null) return pending.Task.WaitAsync(cancellationToken);
            if (recent) throw EndpointHttp.Invalid("The issuer key set is temporarily unavailable.");
            attempted = now;
            pending = completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        _ = LoadAsync(completion, now);
        return completion.Task.WaitAsync(cancellationToken);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Propagate the original exception to all waiters.")]
    private async Task LoadAsync(TaskCompletionSource<JsonElement> completion, DateTimeOffset started)
    {
        try
        {
            static HttpRequestMessage Request(Uri uri)
            {
                var request = new HttpRequestMessage(HttpMethod.Get, uri);
                request.Headers.Accept.ParseAdd("application/json");
                return request;
            }
            var document = await http.JsonAsync(Request, endpoint, false, ProtocolDefaults.MaxKeySetBytes, CancellationToken.None).ConfigureAwait(false);
            if (!document.TryGetProperty("keys", out var keys) || keys.ValueKind != JsonValueKind.Array || keys.GetArrayLength() > 128)
                throw EndpointHttp.Invalid("Invalid issuer key set.");
            lock (gate)
            {
                cached = keys;
                fetched = started;
                pending = null;
                completion.SetResult(cached);
            }
        }
        catch (Exception error)
        {
            lock (gate)
            {
                pending = null;
                completion.SetException(error);
                _ = completion.Task.Exception;
            }
        }
    }
}
