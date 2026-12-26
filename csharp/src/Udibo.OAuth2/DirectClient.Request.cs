using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Udibo.OAuth2;

public sealed partial class DirectClient
{
    private readonly Dictionary<string, string> resourceNonces = new(StringComparer.Ordinal);

    internal static bool Challenge(string line, string scheme, string code)
    {
        var text = line.AsSpan();
        bool active = false;
        while (!text.IsEmpty)
        {
            bool quoted = false;
            int end = 0;
            for (; end < text.Length; end++)
            {
                char c = text[end];
                if (quoted && c == '\\') { end++; continue; }
                if (c == '"') quoted = !quoted;
                if (!quoted && c == ',') break;
            }
            if (quoted) return false;
            var field = text[..end].Trim();
            text = end < text.Length ? text[(end + 1)..] : default;
            int split = field.IndexOfAny(' ', '\t', '=');
            if (split < 0) { active = false; continue; }
            var rest = field[split..].Trim();
            if (!rest.StartsWith("=", StringComparison.Ordinal))
            {
                active = field[..split].Equals(scheme, StringComparison.OrdinalIgnoreCase);
                field = rest;
            }
            int equals = field.IndexOf('=');
            if (!active || equals < 0 || !field[..equals].Trim().Equals("error", StringComparison.OrdinalIgnoreCase)) continue;
            var value = field[(equals + 1)..].Trim();
            if (value.SequenceEqual(code) || value.Length > 1 && value[0] == '"' && value[^1] == '"' && value[1..^1].SequenceEqual(code)) return true;
        }
        return false;
    }

    /// <summary>Sends a request to a trusted resource, retrying once for a matching invalid-token challenge and once per credential for a DPoP nonce.
    /// The factory must produce a fresh, equivalent request for each attempt. This method disposes those requests.
    /// The caller owns the returned response and must bound reading its content. Do not pass user-controlled destinations.</summary>
    public async Task<HttpResponseMessage> SendAsync(Func<HttpRequestMessage> createRequest, CancellationToken cancellationToken = default)
        => (await SendCoreAsync(createRequest, false, cancellationToken).ConfigureAwait(false)).Response;

    private async Task<(HttpResponseMessage Response, TokenBundle? Tokens, long Version)> SendCoreAsync(Func<HttpRequestMessage> createRequest, bool userInfo, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(createRequest);
        var snapshot = await SerializeAsync(async () => (Bundle: await tokens.GetAsync(cancellationToken).ConfigureAwait(false), Version: Volatile.Read(ref version)), cancellationToken).ConfigureAwait(false);
        TokenBundle? bundle = snapshot.Bundle;
        if (userInfo && (bundle is null || bundle.AccessTokenExpiresAt is { } expiry && expiry - options.Clock.GetUtcNow() <= TimeSpan.FromSeconds(30)))
            bundle = await RefreshSessionAsync(null, snapshot.Version, cancellationToken).ConfigureAwait(false);
        string? original = null, nonce = null;
        HttpMethod? method = null;
        bool rotated = false, retriedNonce = false;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var request = createRequest();
            if (request.RequestUri is not { } target || !EndpointHttp.Safe(target, options.AllowInsecureEndpoints) || request.Headers.Host != null)
                throw new ArgumentException("Expected a safe absolute resource URI without a Host override.", nameof(createRequest));
            if (original != null && (target.OriginalString != original || method?.Method != request.Method.Method)) throw new InvalidOperationException("A retry cannot change its method or destination.");
            original = target.OriginalString;
            method = request.Method;
            var origin = target.GetLeftPart(UriPartial.Authority);
            bool attach = bundle != null && !request.Headers.Contains("Authorization");
            AuthenticationHeaderValue? authorization = null;
            Secret? proof = null;
            if (attach)
            {
                if (request.Headers.Contains("DPoP")) throw new ArgumentException("The client sets the proof.", nameof(createRequest));
                var credential = bundle!.AccessToken;
                if (credential.Expose().Any(c => c < '!' || c > '~')) throw EndpointHttp.Invalid("Invalid authorization credential.");
                authorization = new AuthenticationHeaderValue(bundle.TokenType.ToString(), credential.Expose());
                if (bundle.TokenType == TokenScheme.DPoP)
                {
                    var key = options.ProofKey ?? throw InvalidSession();
                    lock (gate) nonce ??= resourceNonces.GetValueOrDefault(origin);
                    proof = key.CreateProof(new(method, target) { AccessToken = credential }, nonce);

                }
                if (snapshot.Version != Volatile.Read(ref version)) throw InvalidSession();
            }
            using var deadline = new CancellationTokenSource(options.Timeout, options.Clock);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
            var http = options.TrustedHttpClient ?? EndpointHttp.PublicClient;
            HttpResponseMessage response;
            try
            {
                if (attach) request.Headers.Authorization = authorization;
                if (proof is not null) request.Headers.Add("DPoP", proof.Expose());
                response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { cancellationToken.ThrowIfCancellationRequested(); throw new TimeoutException("Resource request timed out."); }
            finally { if (attach) { request.Headers.Authorization = null; request.Headers.Remove("DPoP"); } }
            bool keep = false;
            try
            {
                if (response.RequestMessage?.RequestUri is { } final && final.OriginalString != original) throw EndpointHttp.Invalid("Automatic redirects must be disabled.");
                bool proofNonce = false;
                if (attach && bundle!.TokenType == TokenScheme.DPoP && response.Headers.TryGetValues("DPoP-Nonce", out var values) &&
                    values.ToArray() is [var received] && received.Length is > 0 and <= 4096 && received.All(c => c is >= '!' and <= '~' and not '"' and not '\\'))
                {
                    nonce = received;
                    proofNonce = true;
                    lock (gate)
                    {
                        if (resourceNonces.Count >= 128 && !resourceNonces.ContainsKey(origin)) resourceNonces.Remove(resourceNonces.Keys.First());
                        resourceNonces[origin] = received;
                    }
                }
                if (attach && response.StatusCode == HttpStatusCode.Unauthorized && response.Headers.TryGetValues("WWW-Authenticate", out var challenges))
                {
                    var line = string.Join(',', challenges);
                    if (proofNonce && !retriedNonce && Challenge(line, "DPoP", "use_dpop_nonce"))
                    {
                        retriedNonce = true;
                        continue;
                    }
                    if (!userInfo && !rotated && Challenge(line, bundle!.TokenType.ToString(), "invalid_token") && snapshot.Version == Volatile.Read(ref version))
                    {
                        try
                        {
                            await response.Content.LoadIntoBufferAsync(ProtocolDefaults.MaxResponseBytes, linked.Token).ConfigureAwait(false);
                            var current = await SerializeAsync(() => tokens.GetAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
                            if (snapshot.Version != Volatile.Read(ref version)) throw InvalidSession();
                            bundle = current != null && !current.AccessToken.Matches(bundle.AccessToken) ? current : await RefreshSessionAsync(null, snapshot.Version, cancellationToken).ConfigureAwait(false);
                            rotated = true;
                            retriedNonce = false;
                            continue;
                        }
                        catch (UpstreamOAuth2Exception) { }
                    }
                }
                keep = true;
                return (response, bundle, snapshot.Version);
            }
            finally { if (!keep) response.Dispose(); }
        }
    }

    /// <summary>Verify an ID token against the issuer's keys, this client's audience and the configured clock.
    /// Use the callback handler to validate a sign-in and bind it to a pending request.</summary>
    public async Task<JsonElement> VerifyIdTokenAsync(Secret idToken, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(idToken);
        try
        {
            var (endpoints, metadata) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
            return await VerifyIdentityAsync(idToken, endpoints, metadata, null, false, true, cancellationToken).ConfigureAwait(false);
        }
        catch (UpstreamOAuth2Exception error)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var diagnostic = error.Message switch
            {
                IdTokenValidation.IssuerMismatch => IdTokenValidation.IssuerMismatch,
                IdTokenValidation.NotYetValid => IdTokenValidation.NotYetValid,
                _ => "The ID token did not verify."
            };
            throw new UpstreamOAuth2Exception(ErrorCode.ServerError, diagnostic, null, error);
        }
    }

    /// <summary>Read the current session's OpenID Connect UserInfo claims. Checks the subject against the
    /// previously verified ID token when present. Both token stores must protect integrity.</summary>
    public async Task<JsonElement> GetUserInfoAsync(CancellationToken cancellationToken = default)
    {
        var (endpoints, _) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var endpoint = endpoints.UserInfo ?? throw EndpointHttp.Invalid("Missing UserInfo endpoint.");
        HttpRequestMessage Create() => new(HttpMethod.Get, endpoint) { Headers = { Accept = { new("application/json") } } };
        using var deadline = new CancellationTokenSource(options.Timeout, options.Clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        try
        {
            var result = await SendCoreAsync(Create, true, linked.Token).ConfigureAwait(false);
            using var response = result.Response;
            var claims = await EndpointHttp.ReadAsync(response, ProtocolDefaults.MaxResponseBytes, linked.Token).ConfigureAwait(false);
            if (EndpointHttp.ReportedError(claims) is { } error) throw error;
            if (!claims.TryGetProperty("sub", out var subject) || subject.ValueKind != JsonValueKind.String || subject.GetString()!.Length == 0 ||
                OriginalClaims(result.Tokens!.IdToken) is { } original &&
                (!original.TryGetProperty("sub", out var expected) || !JsonElement.DeepEquals(subject, expected)))
                throw EndpointHttp.Invalid("Invalid UserInfo subject.");
            if (result.Version != Volatile.Read(ref version)) throw InvalidSession();
            return claims;
        }
        catch (Exception e) when (e is HttpRequestException or IOException or OperationCanceledException or TimeoutException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw new UpstreamOAuth2Exception(ErrorCode.TemporarilyUnavailable, "UserInfo did not return a complete response.", null, e);
        }
    }
}
