using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>The new session and the optional local destination recorded before authorization.</summary>
public sealed class AuthorizationCallbackResult
{
    internal Secret? ReplacesSession { get; init; }
    internal AuthorizationCallbackResult(TokenBundle tokens, string? returnTo) { Tokens = tokens; ReturnTo = returnTo; }
    /// <summary>Validated token response, excluding refresh credentials.</summary>
    public TokenBundle Tokens { get; }
    /// <summary>A local absolute path, or null if none was supplied.</summary>
    public string? ReturnTo { get; }
}

public sealed partial class DirectClient
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, TaskCompletionSource<AuthorizationCallbackResult>> callbacks = new(StringComparer.Ordinal);
    private long version;
    private long started;
    private long committed;
    private Task lastWrite = Task.CompletedTask;
    private (Uri Address, IssuerKeyCache Cache)? keys;
    private (Uri Address, TokenEndpointClient Client)? tokenEndpoint;

    private static UpstreamOAuth2Exception InvalidResponse() => new(ErrorCode.InvalidRequest, "Invalid authorization response.", null, null);
    private static UpstreamOAuth2Exception InvalidSession() => new(ErrorCode.InvalidGrant, "Unknown, expired or superseded sign-in.", null, null);

    /// <summary>Check only the RFC 9207 issuer parameter of an absolute callback URL.
    /// This does not consume state or validate the rest of the response.</summary>
    public Task VerifyAuthorizationResponseIssuerAsync(Uri callback, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(callback);
        cancellationToken.ThrowIfCancellationRequested();
        if (!callback.IsAbsoluteUri || callback.Fragment.Length != 0 || callback.UserInfo.Length != 0) throw InvalidResponse();
        return VerifyAuthorizationResponseIssuerFieldsAsync(callback.Query.Length > 1 ?
            ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(callback.Query[1..])) : [], cancellationToken);
    }

    /// <summary>Check RFC 9207 on decoded query or form_post fields. Preserve repeated fields when decoding.</summary>
    public async Task VerifyAuthorizationResponseIssuerFieldsAsync(IEnumerable<KeyValuePair<string, string>> fields, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(fields);
        cancellationToken.ThrowIfCancellationRequested();
        string? received = null;
        foreach (var (name, value) in fields)
        {
            if (name != "iss") continue;
            if (received != null || string.IsNullOrEmpty(value)) throw InvalidResponse();
            received = value;
        }
        var (_, metadata) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        CheckResponseIssuer(received, metadata);
    }

    private void CheckResponseIssuer(string? received, JsonElement? metadata)
    {
        string issuer = metadata?.GetProperty("issuer").GetString() ?? options.Issuer.OriginalString;
        if (received != null ? received != issuer && received != alternateIssuer :
            metadata is { } doc && doc.TryGetProperty("authorization_response_iss_parameter_supported", out var required) && required.ValueKind == JsonValueKind.True)
            throw InvalidResponse();
    }

    /// <summary>Validates the callback query and redeems its code once. Concurrent callers with the same response share the exchange.
    /// Cancellation stops waiting after the shared exchange has started.</summary>
    public Task<AuthorizationCallbackResult> HandleAuthorizationCallbackAsync(Uri callback, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(callback);
        cancellationToken.ThrowIfCancellationRequested();
        if (!callback.IsAbsoluteUri || callback.Fragment.Length != 0 || callback.UserInfo.Length != 0 || callback.Query.Length == 0)
            throw InvalidResponse();
        var query = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(callback.Query[1..]));
        if (callbackUri is { } registered)
        {
            static string PathOf(Uri uri) => uri.OriginalString.Split('?', 2)[0];
            if (PathOf(registered) != PathOf(callback)) throw InvalidResponse();
            if (registered.Query.Length > 1)
            {
                var fixedFields = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(registered.Query[1..]));
                var received = query.ToLookup(x => x.Key, x => x.Value, StringComparer.Ordinal);
                foreach (var group in fixedFields.GroupBy(x => x.Key, x => x.Value, StringComparer.Ordinal))
                    if (!received[group.Key].SequenceEqual(group, StringComparer.Ordinal)) throw InvalidResponse();
            }
        }
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in query)
            if (name is "iss" or "code" or "state" or "error" or "error_uri" or "error_description" && !fields.TryAdd(name, value)) throw InvalidResponse();
        var fingerprint = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(callback.OriginalString)));
        TaskCompletionSource<AuthorizationCallbackResult> completion;
        long current;
        lock (gate)
        {
            if (callbacks.TryGetValue(fingerprint, out var running)) return running.Task.WaitAsync(cancellationToken);
            if (callbacks.Count >= 128) throw new UpstreamOAuth2Exception(ErrorCode.TemporarilyUnavailable, "Too many concurrent callbacks.", null, null);
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            callbacks.Add(fingerprint, completion);
            current = Interlocked.Increment(ref started);
        }
        _ = CompleteAsync(fields, fingerprint, completion, current);
        return completion.Task.WaitAsync(cancellationToken);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Propagate the original exception to all concurrent waiters.")]
    private async Task CompleteAsync(Dictionary<string, string> fields, string fingerprint, TaskCompletionSource<AuthorizationCallbackResult> completion, long current)
    {
        bool reportFailure = true;
        try
        {
            var (endpoints, metadata) = await ResolveAsync(CancellationToken.None).ConfigureAwait(false);
            CheckResponseIssuer(fields.GetValueOrDefault("iss"), metadata);
            reportFailure = fields.ContainsKey("error");
            var code = fields.GetValueOrDefault("code");
            var error = fields.GetValueOrDefault("error");
            if ((error == null) == (code == null) || code is "" or Secret.Placeholder ||
                fields.GetValueOrDefault("state") is not { Length: > 0 } state) throw InvalidResponse();
            // Wait for an earlier logout without serializing independent state lookups.
            Task barrier;
            lock (gate) barrier = lastWrite;
            await barrier.ConfigureAwait(false);
            var request = await pending.TakeAsync(RequestKey(state), CancellationToken.None).ConfigureAwait(false);
            if (request == null || !request.IsLive(options.Clock) || !Pkce.IsValidVerifier(request.CodeVerifier.Expose()) ||
                current <= Volatile.Read(ref committed)) throw InvalidSession();
            if (error != null)
            {
                try { throw new UpstreamOAuth2Exception(ErrorCode.Parse(error), "The authorization request was refused.", null, null); }
                catch (FormatException) { throw InvalidResponse(); }
            }
            var grant = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code!,
                ["code_verifier"] = request.CodeVerifier.Expose()
            };
            if (callbackUri is { } redirect) grant.Add("redirect_uri", redirect.OriginalString);
            var result = await ExchangeAsync(grant, endpoints, metadata, request.MaxAge.IsPresent ? request.MaxAge : options.LegacyMaxAge, null, CancellationToken.None).ConfigureAwait(false);
            var bundle = await SaveAsync(current, result, false, CancellationToken.None).ConfigureAwait(false);
            var response = new AuthorizationCallbackResult(bundle, request.ReturnTo == null ? null : RedirectUris.SafeReturnTo(request.ReturnTo, options.DefaultReturnTo, options.MaxReturnToLength)) { ReplacesSession = request.ReplacesSession };
            // A waiter can resume on another thread as soon as the task completes.
            // Retire the in-flight entry first so a replay must take state again.
            lock (gate) callbacks.Remove(fingerprint);
            Notify(new ClientEventArgs.Authenticated(bundle));
            completion.SetResult(response);
        }
        catch (Exception error)
        {
            lock (gate) callbacks.Remove(fingerprint);
            if (reportFailure) Notify(new ClientEventArgs.Failed(error));
            completion.SetException(error);
            _ = completion.Task.Exception;
        }
    }

    private async Task<PendingTokens> ExchangeAsync(Dictionary<string, string> grant, AuthorizationServerEndpoints endpoints,
        JsonElement? metadata, Presence<long> maxAge, JsonElement? original, CancellationToken cancellationToken)
    {
        var endpoint = endpoints.Token ?? throw EndpointHttp.Invalid("Missing token endpoint.");
        TokenEndpointClient sender;
        lock (gate)
        {
            if (tokenEndpoint?.Address.OriginalString != endpoint.OriginalString)
                tokenEndpoint = (endpoint, new(transport, options.Clock, endpoint, options.ClientId, options.ClientSecret, authentication, options.ProofKey));
            sender = tokenEndpoint.Value.Client;
        }
        var result = await sender.ExchangeAsync(grant, cancellationToken).ConfigureAwait(false);
        if (result.Identity is not { } identity)
        {
            if (maxAge.HasValue) throw new UpstreamOAuth2Exception(ErrorCode.LoginRequired, "An ID token is required to verify authentication age.", null, null) { RequiresFreshLogin = true };
            return result;
        }
        var claims = await VerifyIdentityAsync(identity, endpoints, metadata, original, false, grant["grant_type"] is "authorization_code" or "refresh_token", cancellationToken).ConfigureAwait(false);
        if (maxAge.HasValue)
        {
            long now = options.Clock.GetUtcNow().ToUnixTimeSeconds();
            if (!claims.TryGetProperty("auth_time", out var time) || time.ValueKind != JsonValueKind.Number || !time.TryGetDouble(out var at) || !double.IsFinite(at) ||
                at > now + 60 || (maxAge.Value == 0 ? at < now - 660 : at < now - maxAge.Value - 60)) throw new UpstreamOAuth2Exception(ErrorCode.LoginRequired, "Authentication age did not verify.", null, null) { RequiresFreshLogin = true };
        }
        return result;
    }

    private IssuerKeyCache KeysFor(Uri address)
    {
        lock (gate)
        {
            if (keys?.Address.OriginalString != address.OriginalString) keys = (address, new(transport, address, options.Clock));
            return keys.Value.Cache;
        }
    }

    private async Task<JsonElement> VerifyIdentityAsync(Secret identity, AuthorizationServerEndpoints endpoints, JsonElement? metadata, JsonElement? original, bool logout, bool allowOrigin, CancellationToken cancellationToken)
    {
        var address = endpoints.Jwks ?? throw EndpointHttp.Invalid("No ID token verification key source.");
        var allowed = new HashSet<string>(identityAlgorithms, StringComparer.Ordinal);
        if (metadata is { } doc && doc.TryGetProperty("id_token_signing_alg_values_supported", out var offered))
        {
            if (offered.ValueKind != JsonValueKind.Array) throw EndpointHttp.Invalid("Invalid signing algorithm metadata.");
            allowed.IntersectWith(offered.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!));
        }
        var header = IdTokenValidation.Header(identity, allowed, logout: logout);
        var cache = (options.KeyOwner ?? this).KeysFor(address);
        JsonElement set;
        try { set = await cache.GetAsync(header, cancellationToken).ConfigureAwait(false); }
        catch (UpstreamOAuth2Exception) { throw EndpointHttp.Invalid("ID token verification keys are unavailable."); }
        var validation = new IdTokenValidation(metadata?.GetProperty("issuer").GetString() ?? options.Issuer.OriginalString, options.ClientId, options.Clock) { AlternateIssuer = allowOrigin ? alternateIssuer : null };
        return validation.Verify(identity, set, allowed, original: original, logout: logout);
    }

    private Task<TokenBundle> SaveAsync(long current, PendingTokens result, bool preserveRefresh, CancellationToken cancellationToken)
    {
        var bundle = new TokenBundle(result.Access, result.Scheme) { IdToken = result.Identity, Scope = result.Scope, AccessTokenExpiresAt = result.Expiry };
        return SerializeAsync(async () =>
        {
            if (preserveRefresh ? current != Volatile.Read(ref version) : current <= Volatile.Read(ref committed)) throw InvalidSession();
            try
            {
                if (!preserveRefresh) await refresh.ClearAsync(CancellationToken.None).ConfigureAwait(false);
                await tokens.SetAsync(bundle, CancellationToken.None).ConfigureAwait(false);
                if (result.Refresh is { } next) await refresh.SetAsync(next, CancellationToken.None).ConfigureAwait(false);
                if (!preserveRefresh)
                {
                    Volatile.Write(ref committed, current);
                    Interlocked.Increment(ref version);
                }
                return bundle;
            }
            catch
            {
                Interlocked.Increment(ref version);
                try { await tokens.ClearAsync(CancellationToken.None).ConfigureAwait(false); }
                finally { await refresh.ClearAsync(CancellationToken.None).ConfigureAwait(false); }
                throw;
            }
        }, cancellationToken);
    }

    private async Task<T> SerializeAsync<T>(Func<Task<T>> operation, CancellationToken cancellationToken)
    {
        Task previous;
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (gate) { previous = lastWrite; lastWrite = done.Task; }
        try
        {
            await previous.ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            return await operation().ConfigureAwait(false);
        }
        finally { done.SetResult(); }
    }
}
